package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func accessTestJWT(sub, sig string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256"}`)) + "." + enc([]byte(`{"sub":"`+sub+`"}`)) + "." + sig
}

func accessTestAnswer(status int, body string, headers ...AccessHeader) AccessAnswer {
	return NewAccessAnswer(status, headers, []byte(body), true)
}

func TestProbeAccessCompareClasses(t *testing.T) {
	const order = `{"id":1001,"owner":"alice","email":"alice@shop.test","total":"129.90","note":"leave at the door"}`
	const catalog = `{"items":[{"sku":"A-100","title":"Blue lamp"},{"sku":"A-200","title":"Red chair"}]}`
	const page = `<html><script>var build = "x99 y99 z99"</script><h1>Invoice INV-2041</h1><p>alice@shop.test paid 129.90 on 2026-04-02</p></html>`
	const dash = `<p>Welcome alice, invoices 12.50 and 99.10, ref 2041, alice@shop.test</p>`
	denied, same := &AccessDelta{Outcome: "denied"}, &AccessDelta{Outcome: "same"}
	for _, c := range []struct {
		name, method         string
		object               bool
		recorded, owner, got AccessAnswer
		anon                 *AccessDelta
		class, reason        string
	}{
		{"another account reads the object", "GET", true, accessTestAnswer(200, order), accessTestAnswer(200, order), accessTestAnswer(200, order), denied, "access_gap", "anonymous_is_denied"},
		{"order of the keys", "GET", true, accessTestAnswer(200, order), accessTestAnswer(200, order), accessTestAnswer(200, `{"note":"leave at the door","total":"129.90","email":"alice@shop.test","owner":"alice","id":1001}`), denied, "access_gap", "object_route"},
		{"anonymous reads private fields", "GET", true, accessTestAnswer(200, order), accessTestAnswer(200, order), accessTestAnswer(200, order), nil, "access_gap", "private_fields"},
		{"public list", "GET", false, accessTestAnswer(200, catalog), accessTestAnswer(200, catalog), accessTestAnswer(200, catalog), nil, "public_identical", "same_content"},
		{"public list for an account", "GET", false, accessTestAnswer(200, catalog), accessTestAnswer(200, catalog), accessTestAnswer(200, catalog), same, "public_identical", "anonymous_gets_it_too"},
		{"anonymous answer unknown", "GET", true, accessTestAnswer(200, order), accessTestAnswer(200, order), accessTestAnswer(200, order), &AccessDelta{Outcome: "unclear"}, "inconclusive", "anonymous_answer_unclear"},
		{"own data", "GET", false, accessTestAnswer(200, order), accessTestAnswer(200, order), accessTestAnswer(200, `{"id":1002,"owner":"bobby","email":"bob@shop.test","total":"10.00","note":"none given"}`), denied, "inconclusive", "same_fields_other_values"},
		{"error object", "GET", true, accessTestAnswer(200, order), accessTestAnswer(200, order), accessTestAnswer(200, `{"data":null,"warn":"nothing here"}`), denied, "inconclusive", "other_content"},
		{"forbidden", "GET", true, accessTestAnswer(200, order), accessTestAnswer(200, order), accessTestAnswer(403, `{}`), nil, "denied", "status_403"},
		{"hidden", "GET", true, accessTestAnswer(200, order), accessTestAnswer(200, order), accessTestAnswer(404, order), nil, "denied", "status_404"},
		{"login redirect", "GET", true, accessTestAnswer(200, order), accessTestAnswer(200, order), accessTestAnswer(302, "", AccessHeader{"Location", "/signin?next=x"}), nil, "denied", "redirect_to_login"},
		{"server error", "GET", true, accessTestAnswer(200, order), accessTestAnswer(200, order), accessTestAnswer(500, order), nil, "inconclusive", "status_500"},
		{"bad request", "GET", true, accessTestAnswer(200, order), accessTestAnswer(200, order), accessTestAnswer(400, order), nil, "inconclusive", "status_400"},
		{"refused with 200", "GET", true, accessTestAnswer(200, order), accessTestAnswer(200, order), accessTestAnswer(200, `{"success":false,"message":"Access denied"}`), nil, "denied", "denial_in_body"},
		{"login page with 200", "GET", true, accessTestAnswer(200, page), accessTestAnswer(200, page), accessTestAnswer(200, `<form><input name=p type="password"></form>`), nil, "denied", "denial_in_body"},
		{"page", "GET", true, accessTestAnswer(200, page), accessTestAnswer(200, page), accessTestAnswer(200, strings.Replace(page, "x99 y99 z99", "x42 y42 z42", 1)), denied, "access_gap", "same_content"},
		{"own page", "GET", false, accessTestAnswer(200, dash), accessTestAnswer(200, dash), accessTestAnswer(200, `<p>Welcome bobby, invoices 12.51 and 7.10, ref 2077, bob@shop.test</p>`), denied, "inconclusive", "other_content"},
		{"few data words", "GET", false, accessTestAnswer(200, "<p>Hello alice</p>"), accessTestAnswer(200, "<p>Hello alice</p>"), accessTestAnswer(200, "<p>Hello bobby</p>"), denied, "inconclusive", "other_content"},
		{"HEAD", "HEAD", true, accessTestAnswer(200, ""), accessTestAnswer(200, ""), accessTestAnswer(200, ""), nil, "inconclusive", "method_without_content"},
		{"empty", "GET", true, accessTestAnswer(200, ""), accessTestAnswer(200, ""), accessTestAnswer(200, ""), nil, "inconclusive", "owner_body_empty"},
		{"short object", "GET", true, accessTestAnswer(200, `{"id":7,"name":"Bob"}`), accessTestAnswer(200, `{"id":7,"name":"Bob"}`), accessTestAnswer(200, `{"id":7,"name":"Bob"}`), denied, "access_gap", "same_content"},
		{"short counters", "GET", false, accessTestAnswer(200, `{"new":0,"all":0}`), accessTestAnswer(200, `{"new":0,"all":0}`), accessTestAnswer(200, `{"new":0,"all":0}`), denied, "inconclusive", "no_distinctive_value"},
		{"values that change by themselves", "GET", true, accessTestAnswer(200, `{"doc":"contract 77","nonce":"aaaa1111"}`), accessTestAnswer(200, `{"doc":"contract 77","nonce":"bbbb2222"}`), accessTestAnswer(200, `{"doc":"contract 77","nonce":"cccc3333"}`), denied, "access_gap", "same_content"},
		{"common words", "GET", false, accessTestAnswer(200, `{"status":"active","message":"done"}`), accessTestAnswer(200, `{"status":"active","message":"done"}`), accessTestAnswer(200, `{"status":"active","message":"done"}`), denied, "inconclusive", "no_distinctive_value"},
		{"file", "GET", true, accessTestAnswer(200, "%PDF\xff\x00 1"), accessTestAnswer(200, "%PDF\xff\x00 1"), accessTestAnswer(200, "%PDF\xff\x00 1"), denied, "access_gap", "same_content"},
		{"other file", "GET", true, accessTestAnswer(200, "%PDF\xff\x00 1"), accessTestAnswer(200, "%PDF\xff\x00 1"), accessTestAnswer(200, "%PDF\xff\x00 2"), denied, "inconclusive", "other_content"},
		{"cut answer", "GET", true, accessTestAnswer(200, order), accessTestAnswer(200, order), NewAccessAnswer(200, nil, []byte(order), false), denied, "inconclusive", "body_incomplete"},
	} {
		d := CompareAccess(c.method, c.object, c.recorded, c.owner, c.got)
		class, reasons := ClassifyAccess(d, c.anon, c.object)
		if class != c.class || !slices.Contains(reasons, c.reason) {
			t.Errorf("%s: %s %v, want %s with %s", c.name, class, reasons, c.class, c.reason)
		}
		for _, f := range d.ChangedFields {
			if strings.Contains(f, "alice") || strings.Contains(f, "bob") {
				t.Errorf("%s: a changed field holds a value: %q", c.name, f)
			}
		}
	}
}

func TestProbeAccessCompareMutation(t *testing.T) {
	toList := AccessHeader{"Location", "/orders?done=1"}
	to := func(l string) AccessAnswer { return accessTestAnswer(302, "", AccessHeader{"Location", l}) }
	for _, c := range []struct {
		name            string
		recorded, got   AccessAnswer
		outcome, reason string
	}{
		{"accepted", accessTestAnswer(200, `{"ok":true}`), accessTestAnswer(204, ""), "accepted", "mutation_accepted"},
		{"same redirect", accessTestAnswer(302, "", toList), to("https://a.test/orders?done=1"), "accepted", "same_redirect_as_owner"},
		{"redirect with an error", accessTestAnswer(302, "", toList), to("/orders?error=forbidden"), "denied", "redirect_with_error"},
		{"redirect to a new object", to("/orders/7"), to("/orders/8"), "unclear", "other_redirect"},
		{"redirect to another host", accessTestAnswer(302, "", toList), to("https://b.test/orders?done=1"), "unclear", "other_redirect"},
		{"redirect instead of a result", accessTestAnswer(200, `{"ok":true}`), to("/"), "denied", "status_302"},
		{"redirects without a target", accessTestAnswer(302, ""), accessTestAnswer(302, ""), "unclear", "other_redirect"},
		{"cut answer", accessTestAnswer(200, `{"ok":true}`), NewAccessAnswer(200, nil, []byte(`{"ok"`), false), "unclear", "body_incomplete"},
		{"login redirect", accessTestAnswer(302, "", toList), accessTestAnswer(302, "", AccessHeader{"Location", "/login"}), "denied", "redirect_to_login"},
		{"login route itself", accessTestAnswer(302, "", AccessHeader{"Location", "/login"}), accessTestAnswer(302, "", AccessHeader{"Location", "/login"}), "denied", "redirect_to_login"},
		{"refused with 200", accessTestAnswer(200, `{"ok":true}`), accessTestAnswer(200, `{"error":"not authorized"}`), "denied", "denial_in_body"},
		{"forbidden", accessTestAnswer(200, `{"ok":true}`), accessTestAnswer(403, ""), "denied", "status_403"},
		{"invalid", accessTestAnswer(200, `{"ok":true}`), accessTestAnswer(422, ""), "unclear", "status_422"},
	} {
		if d := CompareMutation("https://a.test/orders/7", c.recorded, c.got); d.Outcome != c.outcome || d.Reason != c.reason {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
	if class, _ := ClassifyAccess(AccessDelta{Outcome: "accepted"}, nil, false); class != "access_gap" {
		t.Errorf("an accepted mutation is %s", class)
	}
}

func TestProbeAccessBaselineProblem(t *testing.T) {
	for want, a := range map[string]AccessAnswer{
		"":                       accessTestAnswer(200, "x"),
		"owner_status_401":       accessTestAnswer(401, "x"),
		"owner_body_incomplete":  NewAccessAnswer(200, nil, nil, false),
		"owner_got_a_login_page": accessTestAnswer(200, `<INPUT id=1 type='password'>`),
	} {
		if got := AccessBaselineProblem(a); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestProbeAccessNewAccessAnswerDecodes(t *testing.T) {
	var zipped bytes.Buffer
	w := gzip.NewWriter(&zipped)
	_, _ = w.Write([]byte("hello"))
	_ = w.Close()
	enc := AccessHeader{"content-encoding", "gzip"}
	if a := NewAccessAnswer(200, []AccessHeader{enc}, zipped.Bytes(), true); !a.Whole || string(a.Body) != "hello" {
		t.Errorf("gzip: %+v", a)
	}
	if a := NewAccessAnswer(200, []AccessHeader{enc}, []byte("not gzip"), true); a.Whole {
		t.Error("a body that cannot be decoded counts as whole")
	}
	if a := NewAccessAnswer(200, []AccessHeader{{"Transfer-Encoding", "chunked"}}, []byte("5\r\nhello\r\n0\r\n\r\n"), true); string(a.Body) != "hello" {
		t.Errorf("chunked: %q", a.Body)
	}
	if a := NewAccessAnswer(200, []AccessHeader{{"Transfer-Encoding", "chunked"}}, []byte("2\r\nin\r\n1;x=y\r\n!\r\n0\r\n\r\n"), true); string(a.Body) != "in!" {
		t.Errorf("chunked extension: %q", a.Body)
	}
	if a := NewAccessAnswer(200, []AccessHeader{{"Transfer-Encoding", "chunked"}}, []byte("0\r\n\r\n"), true); string(a.Body) != "" || !a.Whole {
		t.Errorf("only last chunk: %q %v", a.Body, a.Whole)
	}
}

func TestProbeAccessSplitHeaders(t *testing.T) {
	credentials, carried := SplitAccessHeaders([]AccessHeader{
		{"Host", "a.test"}, {"Cookie", "sid=1"}, {"authorization", "Bearer x"}, {"X-Api-Key", "k"}, {"X-CSRF-Token", "c"},
		{"X-User-Id", "5"}, {"X-Custom", accessTestJWT("alice", "c2ln")}, {"User-Agent", "ua"}, {"Accept", "*/*"}, {"referer", "https://a.test/"}, {"Sec-Fetch-User", "?1"},
		{"Content-Length", "4"}, {"Transfer-Encoding", "chunked"}, {"If-None-Match", "x"}, {"Range", "bytes=0-1"},
		{"X-HTTP-Method-Override", "DELETE"}, {"X-Forwarded-Host", "b.test"}, {"Referer", "https://a.test/?t=1"}, {":authority", "a.test"}, {"X-Empty", " "},
	})
	names := func(hs []AccessHeader) string {
		var out []string
		for _, h := range hs {
			out = append(out, h.Name)
		}
		return strings.Join(out, " ")
	}
	if got := names(credentials); got != "Cookie authorization X-Api-Key X-CSRF-Token X-User-Id X-Custom" {
		t.Errorf("credentials = %s", got)
	}
	if got := names(carried); got != "User-Agent Accept referer Sec-Fetch-User" {
		t.Errorf("carried = %s", got)
	}
}

func TestProbeAccessSameAccountAndLabels(t *testing.T) {
	alice := []AccessHeader{{"Authorization", "Bearer " + accessTestJWT("alice", "c2lnMQ")}}
	if !SameAccessAccount(alice, []AccessHeader{{"Cookie", "a=1; jwt=" + accessTestJWT("alice", "c2lnMg")}}) {
		t.Error("a renewed token of one subject is another account")
	}
	if SameAccessAccount(alice, []AccessHeader{{"Authorization", "Bearer " + accessTestJWT("bob", "c2lnMQ")}}) {
		t.Error("two subjects are one account")
	}
	if !SameAccessAccount([]AccessHeader{{"Cookie", "s=1"}, {"X-Key", "2"}}, []AccessHeader{{"x-key", "2"}, {"cookie", "s=1"}}) {
		t.Error("the same values are two accounts")
	}
	if !SameAccessAccount([]AccessHeader{{"Cookie", "a=1; b=2"}}, []AccessHeader{{"cookie", "b=2;a=1;"}}) {
		t.Error("the order of the cookies makes another account")
	}
	if SameAccessAccount([]AccessHeader{{"Cookie", "a=1; b=2"}}, []AccessHeader{{"Cookie", "a=1; b=3"}}) {
		t.Error("two cookie values are one account")
	}
	if SameAccessAccount(nil, alice) {
		t.Error("anonymous is an account")
	}

	if got := AccessPrincipalLabel(nil); got != "anon" {
		t.Errorf("no credentials label = %q", got)
	}
	l1 := AccessPrincipalLabel(alice)
	l2 := AccessPrincipalLabel([]AccessHeader{{"Cookie", "jwt=" + accessTestJWT("alice", "other-sig")}})
	l3 := AccessPrincipalLabel([]AccessHeader{{"Authorization", "Bearer " + accessTestJWT("bob", "c2lnMQ")}})
	if l1 != l2 || l1 == l3 {
		t.Errorf("labels: alice=%q renewed=%q bob=%q", l1, l2, l3)
	}
	for _, l := range []string{l1, l3} {
		if !strings.HasPrefix(l, "auth:") || len(l) != len("auth:")+12 {
			t.Errorf("label %q is not auth:<12 hex>", l)
		}
		if strings.Contains(l, "alice") || strings.Contains(l, "bob") || strings.Contains(l, "c2lnMQ") {
			t.Errorf("label leaks credential material: %q", l)
		}
	}
}

func TestProbeAccessReplayRefusal(t *testing.T) {
	owner := []AccessHeader{{"Cookie", "sid=0123456789abcdef; theme=dark"}}
	form := []AccessHeader{{"Content-Type", "application/x-www-form-urlencoded"}}
	jsonType := []AccessHeader{{"Content-Type", "application/json"}}
	for _, c := range []struct {
		name, method, url string
		headers           []AccessHeader
		body, refusal     string
		mutates           bool
	}{
		{"read", "GET", "https://a.test/api/orders/7?keyword=lamp&author=x&start=0&sort=design", nil, "", "", false},
		{"action word in a search", "GET", "https://a.test/orders?q=delete&status=start", nil, "", "", false},
		{"own host", "GET", "https://a.test/x", []AccessHeader{{"Host", "A.test:443"}}, "", "", false},
		{"other host", "GET", "https://a.test/x", []AccessHeader{{"Host", "b.test"}}, "", "other_host_header", false},
		{"post", "POST", "https://a.test/api/orders", jsonType, `{"qty":1}`, "", true},
		{"patch", "PATCH", "https://a.test/api/orders/7", jsonType, `{"qty":1}`, "", true},
		{"get that deletes", "GET", "https://a.test/orders/7/delete", nil, "", "", true},
		{"camel case", "GET", "https://a.test/deleteOrder?id=7", nil, "", "", true},
		{"action parameter", "GET", "https://a.test/orders?action=remove&id=7", nil, "", "", true},
		{"method parameter", "GET", "https://a.test/orders?_method=DELETE", nil, "", "", true},
		{"bare parameter", "GET", "https://a.test/orders?delete=7", nil, "", "", true},
		{"method header", "GET", "https://a.test/orders/7", []AccessHeader{{"x-http-method-override", "PUT"}}, "", "method_override", false},
		{"preflight", "OPTIONS", "https://a.test/orders/7", []AccessHeader{{"Access-Control-Request-Method", "PUT"}}, "", "", false},
		{"logout", "POST", "https://a.test/user/logout", nil, "", "logout_route", false},
		{"logout action", "GET", "https://a.test/index?do=logout", nil, "", "logout_route", false},
		{"logout parameter", "GET", "https://a.test/?logout=1", nil, "", "logout_route", false},
		{"trace", "TRACE", "https://a.test/", nil, "", "unsupported_method", false},
		{"token in url", "GET", "https://a.test/x?access_token=zzz", nil, "", "credential_in_url", false},
		{"jwt in path", "GET", "https://a.test/x/" + accessTestJWT("a", "c2ln"), nil, "", "credential_in_url", false},
		{"cookie value in url", "GET", "https://a.test/x?q=0123456789abcdef", nil, "", "credential_in_url", false},
		{"userinfo", "GET", "https://u:p@a.test/x", nil, "", "credential_in_url", false},
		{"password in form", "POST", "https://a.test/x", form, "name=a&password=b", "credential_in_body", true},
		{"csrf in json", "POST", "https://a.test/x", jsonType, `{"a":{"csrfToken":"b"}}`, "credential_in_body", true},
		{"multipart", "POST", "https://a.test/x", nil, "--b\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\nx\r\n--b--", "credential_in_body", true},
		{"cookie value in body", "POST", "https://a.test/x", nil, "<v>0123456789abcdef</v>", "credential_in_body", true},
	} {
		refusal, mutates := AccessReplayRefusal(AccessExchange{Method: c.method, URL: c.url, Headers: c.headers, Body: []byte(c.body)}, owner)
		if refusal != c.refusal || mutates != c.mutates {
			t.Errorf("%s: %q %v, want %q %v", c.name, refusal, mutates, c.refusal, c.mutates)
		}
	}
}

func TestProbeAccessRoutesHoldNoSecret(t *testing.T) {
	if o := AccessOrigin("HTTPS://A.test./x"); o != "https://a.test:443" {
		t.Errorf("origin = %q", o)
	}
	if AccessOrigin("ftp://a.test/") != "" || AccessOrigin("/x") != "" {
		t.Error("a URL without a web origin has one")
	}
	route, object := AccessRoute("https://a.test/api/orders/1001?token=SECRET")
	if route != "/api/orders/{id}" || !object {
		t.Errorf("route = %q %v", route, object)
	}
	route, object = AccessRoute("https://a.test/api/products")
	if route != "/api/products" || object {
		t.Errorf("literal route = %q %v", route, object)
	}
	to := func(l string) string {
		return AccessRedirect("https://a.test/x", accessTestAnswer(302, "", AccessHeader{"Location", l}))
	}
	if got := to("/signin?next=/x&ticket=SECRET"); got != "/signin" {
		t.Errorf("redirect = %q", got)
	}
	if got := to("https://b.test/cb?code=SECRET"); got != "another origin: /cb" {
		t.Errorf("redirect = %q", got)
	}
}

func TestProbeAccessExchangeLoadsAndChecksTask(t *testing.T) {
	tr, _ := openTraffic(t)
	chunkedReq := []AccessHeader{
		{Name: "Host", Value: "a.test"},
		{Name: "Cookie", Value: "sid=1"},
		{Name: "Transfer-Encoding", Value: "chunked"},
	}
	id := diffSeed(t, tr, diffSeedExchange{ID: "acc-1", Method: "POST", URL: "http://a.test/x?q=1", Status: 200,
		ReqHeaders: chunkedReq, ReqBody: "2\r\nin\r\n1;x=y\r\n!\r\n0\r\n\r\n",
		RespHeaders: []AccessHeader{{Name: "X-A", Value: "b"}}, RespBody: "out"})
	x, err := tr.AccessExchange(context.Background(), 0, " "+id+" ")
	if err != nil {
		t.Fatal(err)
	}
	if x.ID != id || x.Method != "POST" || x.URL != "http://a.test/x?q=1" || string(x.Body) != "in!" ||
		x.Answer.Status != 200 || string(x.Answer.Body) != "out" || !x.Answer.Whole ||
		accessHeaderValue(x.Headers, "Cookie") != "sid=1" || accessHeaderValue(x.Answer.Headers, "X-A") != "b" {
		t.Errorf("exchange = %+v", x)
	}
	for _, bad := range []string{"", "missing"} {
		if _, err := tr.AccessExchange(context.Background(), 0, bad); err == nil {
			t.Errorf("exchange %q can be read", bad)
		}
	}

	// Task attribution is enforced: an exchange of another task or an unowned
	// legacy exchange is refused for task-bound calls, while taskID 0 stays a
	// host-global read for offline comparisons.
	mine := diffSeed(t, tr, diffSeedExchange{ID: "acc-mine", URL: "http://a.test/mine"})
	other := diffSeed(t, tr, diffSeedExchange{ID: "acc-other", URL: "http://a.test/other"})
	unowned := diffSeed(t, tr, diffSeedExchange{ID: "acc-unowned", URL: "http://a.test/unowned"})
	if _, err := tr.DB().Exec(`UPDATE exchanges SET task_id=42 WHERE id IN (?,?)`, mine, other); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`UPDATE exchanges SET task_id=43 WHERE id=?`, other); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.AccessExchange(context.Background(), 42, mine); err != nil {
		t.Errorf("own exchange refused: %v", err)
	}
	if _, err := tr.AccessExchange(context.Background(), 42, other); err == nil {
		t.Error("an exchange of another task was readable")
	}
	if _, err := tr.AccessExchange(context.Background(), 42, unowned); err == nil {
		t.Error("an unowned exchange was readable as task-bound evidence")
	}
	if _, err := tr.AccessExchange(context.Background(), 0, unowned); err != nil {
		t.Errorf("taskID 0 read refused: %v", err)
	}
}

func TestProbeBuildReplayPlanIsReadOnlyByDefault(t *testing.T) {
	src := AccessExchange{
		ID: "src", Method: "GET", URL: "https://a.test/api/orders/7?q=1",
		Headers: []AccessHeader{
			{Name: "Host", Value: "a.test"},
			{Name: "Cookie", Value: "sid=alice-session-value"},
			{Name: "Accept", Value: "application/json"},
			{Name: "X-CSRF-Token", Value: "csrf-alice"},
		},
		Body: []byte("x=1"),
	}
	creds, carried := SplitAccessHeaders(src.Headers)
	if len(creds) != 2 || len(carried) != 1 {
		t.Fatalf("split: creds=%v carried=%v", creds, carried)
	}
	plan, err := BuildReplayPlan(src, carried, nil, false) // anonymous
	if err != nil {
		t.Fatalf("anonymous read refused: %v", err)
	}
	if len(plan.Headers) != 1 || plan.Headers[0].Name != "Accept" || plan.Mutation {
		t.Errorf("anonymous plan carries credentials or mutates: %+v", plan)
	}
	plan, err = BuildReplayPlan(src, carried, creds, false) // owner read
	if err != nil || len(plan.Headers) != 3 || plan.Mutation {
		t.Errorf("owner plan: %+v err=%v", plan, err)
	}

	post := AccessExchange{ID: "post", Method: "POST", URL: "https://a.test/api/orders", Body: []byte(`{"qty":1}`),
		Headers: []AccessHeader{{Name: "Content-Type", Value: "application/json"}, {Name: "Authorization", Value: "Bearer alice-token"}}}
	pc, pcar := SplitAccessHeaders(post.Headers)
	if _, err := BuildReplayPlan(post, pcar, pc, false); err == nil {
		t.Fatal("a mutation was allowed without allow_mutations")
	} else {
		var ref *ReplayRefusal
		if !errors.As(err, &ref) || ref.Reason != "needs_allow_mutations" || !ref.Mutation {
			t.Errorf("refusal = %v", err)
		}
	}
	if plan, err := BuildReplayPlan(post, pcar, pc, true); err != nil || !plan.Mutation || plan.Method != "POST" {
		t.Errorf("allowed mutation plan: %+v err=%v", plan, err)
	}

	// A GET route that changes something needs the same consent.
	del := AccessExchange{ID: "del", Method: "GET", URL: "https://a.test/api/orders/7/delete", Headers: []AccessHeader{{Name: "Cookie", Value: "sid=alice-session-value"}}}
	if _, err := BuildReplayPlan(del, nil, del.Headers, false); err == nil {
		t.Fatal("a mutating GET route was allowed without allow_mutations")
	}
	// A logout route is never sent.
	logout := AccessExchange{ID: "logout", Method: "GET", URL: "https://a.test/logout", Headers: []AccessHeader{{Name: "Cookie", Value: "sid=alice-session-value"}}}
	if _, err := BuildReplayPlan(logout, nil, logout.Headers, true); err == nil {
		t.Fatal("a logout route was allowed")
	}
	// A credential in the URL is never sent.
	inURL := AccessExchange{ID: "u", Method: "GET", URL: "https://a.test/x?access_token=zzz"}
	if _, err := BuildReplayPlan(inURL, nil, nil, false); err == nil {
		t.Fatal("a credential in the URL was allowed")
	}
}

type replayRoundTripFunc func(*http.Request) (*http.Response, error)

func (f replayRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func replayTestResponse(status int, headers map[string][]string, body string) *http.Response {
	h := http.Header{}
	for k, vs := range headers {
		for _, v := range vs {
			h.Add(k, v)
		}
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: &http.Request{}}
}

func TestProbeReplayWithClientNeverFollowsRedirects(t *testing.T) {
	calls := 0
	var gotReq *http.Request
	var gotBody string
	client := &http.Client{Transport: replayRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		gotReq = r
		if r.Body != nil {
			b, _ := io.ReadAll(r.Body)
			gotBody = string(b)
		}
		return replayTestResponse(302, map[string][]string{"Location": {"/next"}, "X-A": {"b", "c"}}, "moved"), nil
	})}
	plan := ReplayPlan{Method: "GET", URL: "https://93.184.216.34/x?q=1", Headers: []AccessHeader{
		{Name: "Host", Value: "93.184.216.34"},
		{Name: "Accept", Value: "application/json"},
		{Name: "Cookie", Value: "sid=1"},
		{Name: "Content-Length", Value: "999"},
	}}
	ans, err := replayWithClient(context.Background(), client, plan, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("redirect was followed: %d calls", calls)
	}
	if gotReq.Method != "GET" || gotReq.URL.String() != "https://93.184.216.34/x?q=1" || gotReq.Host != "93.184.216.34" ||
		gotReq.Header.Get("Accept") != "application/json" || gotReq.Header.Get("Cookie") != "sid=1" {
		t.Errorf("sent request = %s %s host=%q headers=%v", gotReq.Method, gotReq.URL, gotReq.Host, gotReq.Header)
	}
	if ans.Status != 302 || !ans.Whole || string(ans.Body) != "moved" || ans.ExchangeID != "" {
		t.Errorf("answer = %+v", ans)
	}
	if got := accessHeaderValue(ans.Headers, "Location"); got != "/next" {
		t.Errorf("Location = %q", got)
	}
	values := 0
	for _, h := range ans.Headers {
		if h.Name == "X-A" {
			values++
		}
	}
	if values != 2 {
		t.Errorf("repeated response header values collapsed: %v", ans.Headers)
	}

	// A POST body is sent with the computed Content-Length.
	post := ReplayPlan{Method: "POST", URL: "https://93.184.216.34/api", Body: []byte(`{"qty":1}`), Mutation: true, Headers: []AccessHeader{{Name: "Content-Type", Value: "application/json"}, {Name: "Content-Length", Value: "999"}}}
	if _, err := replayWithClient(context.Background(), client, post, 1<<20); err != nil {
		t.Fatal(err)
	}
	if gotBody != `{"qty":1}` || gotReq.ContentLength != int64(len(`{"qty":1}`)) {
		t.Errorf("body=%q content-length=%d", gotBody, gotReq.ContentLength)
	}

	// Response gzip is decoded; truncation is not reported as whole.
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, _ = zw.Write([]byte("hello gzip"))
	_ = zw.Close()
	gzClient := &http.Client{Transport: replayRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return replayTestResponse(200, map[string][]string{"Content-Encoding": {"gzip"}}, zipped.String()), nil
	})}
	ans, err = replayWithClient(context.Background(), gzClient, plan, 1<<20)
	if err != nil || !ans.Whole || string(ans.Body) != "hello gzip" {
		t.Errorf("gzip answer = %+v err=%v", ans, err)
	}
	cut, err := replayWithClient(context.Background(), gzClient, plan, 4)
	if err != nil || cut.Whole {
		t.Errorf("truncated answer = %+v err=%v", cut, err)
	}
	if len(cut.Body) != 0 && len(cut.Body) > 4 {
		t.Errorf("truncated body length = %d", len(cut.Body))
	}

	// The SSRF guard refuses loopback before the transport is called.
	blocked := false
	guardClient := &http.Client{Transport: replayRoundTripFunc(func(*http.Request) (*http.Response, error) {
		blocked = true
		return replayTestResponse(200, nil, "no"), nil
	})}
	if _, err := replayWithClient(context.Background(), guardClient, ReplayPlan{Method: "GET", URL: "http://127.0.0.1/x"}, 1<<20); !errors.Is(err, ErrReplayBlocked) || blocked {
		t.Errorf("loopback target: err=%v blocked=%v", err, blocked)
	}

	// Header injection is refused before the transport is called.
	badHeader := false
	badClient := &http.Client{Transport: replayRoundTripFunc(func(*http.Request) (*http.Response, error) {
		badHeader = true
		return replayTestResponse(200, nil, "no"), nil
	})}
	if _, err := replayWithClient(context.Background(), badClient, ReplayPlan{Method: "GET", URL: "https://93.184.216.34/x", Headers: []AccessHeader{{Name: "X-A", Value: "a\r\nb"}}}, 1<<20); err == nil || badHeader {
		t.Errorf("header injection: err=%v sent=%v", err, badHeader)
	}
}

func TestProbeReplayHTTPClientNoProxyUsesValidatingDialer(t *testing.T) {
	tr, _ := openTraffic(t)
	client, err := tr.ReplayHTTPClient(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tr1, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type %T", client.Transport)
	}
	if tr1.Proxy != nil {
		t.Error("a client without a running capture proxy must not use a proxy")
	}
	if tr1.DialContext == nil {
		t.Error("direct replay transport must use netguard's validating dialer")
	}
	if client.CheckRedirect == nil {
		t.Error("replay client must refuse redirects")
	}
	if client.Jar != nil {
		t.Error("replay client must not share a cookie jar")
	}
}

func TestProbeReplayClientForTaskSignsProxyCredential(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:8788")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	// A CA file makes ReplayHTTPClientForTask choose the capture-proxy path.
	if err := os.MkdirAll(filepath.Dir(tr.CACertPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tr.CACertPath(), []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	client, err := tr.ReplayHTTPClientForTask(42, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tr1, ok := client.Transport.(*http.Transport)
	if !ok || tr1.Proxy == nil {
		t.Fatalf("task client did not choose the capture proxy: %#v", client.Transport)
	}
	req, _ := http.NewRequest("GET", "https://93.184.216.34/x", nil)
	pu, err := tr1.Proxy(req)
	if err != nil || pu == nil || pu.User == nil {
		t.Fatalf("proxy URL = %v err=%v", pu, err)
	}
	if pu.User.Username() != "obsidra-task" {
		t.Errorf("proxy user = %q, want obsidra-task", pu.User.Username())
	}
	pass, _ := pu.User.Password()
	if !strings.HasPrefix(pass, "42.") || len(pass) <= len("42.") {
		t.Errorf("proxy password does not carry the signed task id: %q", pass)
	}
	// The credential is a signed proxy URL for this traffic store, not a raw
	// task number a client could forge for another task.
	if other, err := tr.ReplayHTTPClientForTask(43, time.Second); err != nil {
		t.Fatal(err)
	} else if pu43, _ := other.Transport.(*http.Transport).Proxy(req); pu43 == nil || pu43.User == nil {
		t.Errorf("task 43 client has no proxy credential")
	} else if p43, _ := pu43.User.Password(); p43 == pass {
		t.Errorf("task 42 and task 43 share a proxy credential")
	}
	// taskID 0 stays unattributed.
	plain, err := tr.ReplayHTTPClientForTask(0, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if pu0, _ := plain.Transport.(*http.Transport).Proxy(req); pu0 == nil || pu0.User != nil {
		t.Errorf("taskID 0 proxy URL carries userinfo: %v", pu0)
	}
}

func TestProbeReplayExchangeLookupIsTaskBound(t *testing.T) {
	tr, _ := openTraffic(t)
	// Both rows sort after the start marker; the lexically first belongs to
	// another task, so an unfiltered lookup would cite the wrong exchange.
	other := diffSeed(t, tr, diffSeedExchange{ID: "lookup-a", URL: "https://a.test/same?q=1"})
	mine := diffSeed(t, tr, diffSeedExchange{ID: "lookup-b", URL: "https://a.test/same?q=1"})
	if _, err := tr.DB().Exec(`UPDATE exchanges SET task_id=43 WHERE id=?`, other); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`UPDATE exchanges SET task_id=42 WHERE id=?`, mine); err != nil {
		t.Fatal(err)
	}
	started := time.Now().Add(-time.Second)
	plan := ReplayPlan{Method: "GET", URL: "https://a.test/same?q=1"}
	if got := tr.findReplayExchangeID(context.Background(), started, plan, 42); got != mine {
		t.Errorf("task-bound lookup = %q, want %q", got, mine)
	}
	if got := tr.findReplayExchangeID(context.Background(), started, plan, 0); got != other {
		t.Errorf("unattributed lookup = %q, want %q", got, other)
	}
	if got := tr.findReplayExchangeID(context.Background(), started, plan, 99); got != "" {
		t.Errorf("lookup for a task with no replay = %q, want empty", got)
	}
}
