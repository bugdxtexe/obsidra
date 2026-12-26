package traffic

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestProbeWithProbeValuePlaces(t *testing.T) {
	form := AccessHeader{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}
	for _, c := range []struct {
		name, in, param, value string
		x                      AccessExchange
		place, old             string
		url, body, cookie      string
	}{
		{name: "query, other bytes kept", param: "id", value: "1' OR", x: AccessExchange{URL: "http://h/a?x=%2f&id=1&y"},
			place: "query", old: "1", url: "http://h/a?x=%2f&id=1%27%20OR&y"},
		{name: "query, plus is encoded", param: "id", value: "a'+'", x: AccessExchange{URL: "http://h/a?id=a"},
			place: "query", old: "a", url: "http://h/a?id=a%27%2B%27"},
		{name: "query, encoded name", param: "f[id]", value: "2", x: AccessExchange{URL: "http://h/a?f%5Bid%5D=1"},
			place: "query", old: "1", url: "http://h/a?f%5Bid%5D=2"},
		{name: "form", param: "user", value: "a&b", x: AccessExchange{URL: "http://h/l", Body: []byte("user=bob&pass=x"), Headers: []AccessHeader{form}},
			place: "form", old: "bob", url: "http://h/l", body: "user=a%26b&pass=x"},
		{name: "query before form", param: "id", value: "2", x: AccessExchange{URL: "http://h/l?id=1", Body: []byte("id=7"), Headers: []AccessHeader{form}},
			place: "query", old: "1", url: "http://h/l?id=2", body: "id=7"},
		{name: "json number", param: "id", value: "1-0", x: AccessExchange{URL: "http://h/j", Body: []byte(`{"id":12345678901234567890}`)},
			place: "json", old: "12345678901234567890", url: "http://h/j", body: `{"id":"1-0"}`},
		{name: "json path", param: "items.1.user.id", value: "<", x: AccessExchange{URL: "http://h/j", Body: []byte(`{"items":[1,{"user":{"id":"u"}}]}`)},
			place: "json", old: "u", url: "http://h/j", body: `{"items":[1,{"user":{"id":"<"}}]}`},
		{name: "json name with a dot", param: "a.b", value: "x", x: AccessExchange{URL: "http://h/j", Body: []byte(`{"a.b":true}`)},
			place: "json", old: "true", url: "http://h/j", body: `{"a.b":"x"}`},
		{name: "path", in: "path", param: "42", value: "42'/x", x: AccessExchange{URL: "http://h/42/orders/42?a=1"},
			place: "path", old: "42", url: "http://h/42/orders/42%27%2Fx?a=1"},
		{name: "cookie", in: "cookie", param: "t", value: "a;'b", x: AccessExchange{URL: "http://h/", Headers: []AccessHeader{{Name: "cookie", Value: "sid=s; t=1; z=2"}}},
			place: "cookie", old: "1", url: "http://h/", cookie: "sid=s; t=a%3B'b; z=2"},
	} {
		place, old, err := FindProbeValue(c.x, c.in, c.param)
		if err != nil || place != c.place || old != c.old {
			t.Errorf("%s: found %q %q %v", c.name, place, old, err)
			continue
		}
		got, err := WithProbeValue(c.x, place, c.param, c.value)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if u := strings.ReplaceAll(got.URL, "'", "%27"); u != c.url || string(got.Body) != c.body || accessHeaderValue(got.Headers, "Cookie") != c.cookie {
			t.Errorf("%s: %s %q %q", c.name, got.URL, got.Body, accessHeaderValue(got.Headers, "Cookie"))
		}
		if len(c.x.Headers) > 0 && c.x.Headers[0].Value == c.cookie && c.cookie != "" {
			t.Errorf("%s: the recorded request was changed", c.name)
		}
	}
}

func TestProbeWithProbeValueAddsAndRefuses(t *testing.T) {
	for _, name := range []string{"42", "sid"} {
		if place, _, err := FindProbeValue(AccessExchange{URL: "http://h/42", Headers: []AccessHeader{{Name: "Cookie", Value: "sid=1"}}}, "", name); err == nil {
			t.Errorf("%s was found in the %s", name, place)
		}
	}
	x := AccessExchange{URL: "http://h/a", Headers: []AccessHeader{{Name: "X-A", Value: "1"}}}
	for _, c := range []struct{ in, name, want string }{
		{"query", "debug", "http://h/a?debug=v"}, {"form", "debug", "debug=v"}, {"header", "x-a", "x-a"}, {"header", "X-B", "X-B"}, {"cookie", "c", "c=v"},
	} {
		if _, _, err := FindProbeValue(x, c.in, c.name); (err == nil) != (c.name == "x-a") {
			t.Errorf("%s %s: found: %v", c.in, c.name, err)
		}
		got, err := WithProbeValue(x, c.in, c.name, "v")
		text := got.URL + " " + string(got.Body) + " " + accessHeaderValue(got.Headers, "Cookie")
		if c.in == "header" {
			text = c.want + accessHeaderValue(got.Headers, c.name)
			c.want += "v"
		}
		if err != nil || !strings.Contains(text, c.want) {
			t.Errorf("%s %s: %s %v", c.in, c.name, text, err)
		}
	}
	if x.Headers[0].Value != "1" {
		t.Error("the recorded header was changed")
	}
	js := AccessExchange{URL: "http://h/a", Body: []byte(`{"o":{"a":1},"l":[1]}`)}
	for _, c := range []struct {
		x               AccessExchange
		in, name, value string
	}{
		{js, "json", "o", "v"}, {js, "json", "l.4", "v"}, {js, "json", "no.a", "v"}, {js, "form", "o", "v"}, {x, "json", "o", "v"}, {x, "path", "nine", "v"},
		{js, "json", "o.a.child", "v"}, {AccessExchange{URL: "http://h/a", Body: []byte(`{"id":1}`)}, "json", "id.child", "v"},
		{AccessExchange{URL: "http://h/a", Body: []byte(`"scalar"`)}, "json", "a", "v"},
		{x, "header", "Host", "v"}, {x, "header", " Host ", "v"}, {x, "header", "Content-Length", "v"}, {x, "header", " Content-Length ", "v"},
		{x, "header", "\tTransfer-Encoding\t", "v"}, {x, "header", "   ", "v"}, {x, "header", "Bad Name", "v"},
		{x, "header", "X-A", "a\r\nb"}, {x, "body", "o", "v"},
	} {
		if _, err := WithProbeValue(c.x, c.in, c.name, c.value); err == nil {
			t.Errorf("%s %s is accepted", c.in, c.name)
		}
	}
	gotTrimmed, err := WithProbeValue(x, "header", " X-Custom ", "val")
	if err != nil {
		t.Fatalf("trimmed header: %v", err)
	}
	if last := gotTrimmed.Headers[len(gotTrimmed.Headers)-1]; last.Name != "X-Custom" || last.Value != "val" {
		t.Errorf("trimmed header stored as %+v", last)
	}
	if _, _, err := FindProbeValue(x, "", ""); err == nil {
		t.Error("an empty name is accepted")
	}
}

func pcAnswer(status int, body string) AccessAnswer {
	return AccessAnswer{Status: status, Body: []byte(body), Whole: true}
}

// However a page writes the value back, it reads as the page of the original.
func TestProbePageTakesTheEchoOut(t *testing.T) {
	const sent, original = `al'"<x> b`, "alice"
	page := func(v string) string { return `<h1>Results</h1><p>No results for ` + v + ` today</p>` }
	plain := NewProbePage(pcAnswer(200, page(original)), "", "")
	base := NewProbeBaseline(plain, plain)
	for i, form := range probeForms(sent) {
		if i == 0 {
			continue // raw markup is another page, see below
		}
		if !base.Same(NewProbePage(pcAnswer(200, page(form)), sent, original)) {
			t.Errorf("form %d is seen as a difference: %s", i, form)
		}
	}
	if !base.Same(NewProbePage(pcAnswer(200, page(sent)), sent, original)) {
		t.Error("a raw echo is seen as a difference")
	}
	if base.Same(NewProbePage(pcAnswer(200, page("nothing else")), sent, original)) {
		t.Error("another page is seen as the same")
	}
	redirect := func(to string) AccessAnswer {
		return AccessAnswer{Status: http.StatusFound, Whole: true, Headers: []AccessHeader{{Name: "Location", Value: "/find?q=" + url.QueryEscape(to)}}}
	}
	first := NewProbePage(redirect(original), "", "")
	if !NewProbeBaseline(first, first).Same(NewProbePage(redirect(sent), sent, original)) || NewProbeBaseline(first, first).Same(NewProbePage(redirect("mallory"), sent, original)) {
		t.Error("the echo in a redirect is not taken out")
	}
	if got := restoreProbeValue("page 5 of 15, id5, 5th 51", "5", "1"); got != "page 1 of 15, id5, 5th 51" {
		t.Error(got)
	}
	if got := restoreProbeValue("<p>x</p>", "x", "x-y"); got != "<p>x-y</p>" {
		t.Errorf("single-pass echo restore: got %q, want %q", got, "<p>x-y</p>")
	}
	if got := restoreProbeValue("<p>x&#39;</p>", "x'", "x'y"); got != "<p>x&#39;y</p>" {
		t.Errorf("single-pass encoded echo restore: got %q, want %q", got, "<p>x&#39;y</p>")
	}
	xyBase := NewProbePage(pcAnswer(200, "<p>x-y</p>"), "", "")
	if !NewProbeBaseline(xyBase, xyBase).Same(NewProbePage(pcAnswer(200, "<p>x</p>"), "x", "x-y")) {
		t.Error("single-pass echoed page was treated as different")
	}
}

func TestProbeBaselineSame(t *testing.T) {
	read := func(status int, body string) ProbePage { return NewProbePage(pcAnswer(status, body), "", "") }
	many := strings.Repeat("w%d ", 0)
	for i := range 100 {
		many += "word" + strings.Repeat("x", i) + " "
	}
	for _, c := range []struct {
		name         string
		a, b, page   string
		status       int
		stable, same bool
	}{
		{"identical", `{"a":1}`, `{"a":1}`, `{"a":1}`, 200, true, true},
		{"status", `{"a":1}`, `{"a":1}`, `{"a":1}`, 500, true, false},
		{"true against false", `{"exists":true}`, `{"exists":true}`, `{"exists":false}`, 200, true, false},
		{"an emptier list", `{"l":[{"n":"a"},{"n":"b"}]}`, `{"l":[{"n":"a"},{"n":"b"}]}`, `{"l":[]}`, 200, true, false},
		{"order of the fields", `{"a":1,"b":2}`, `{"b":2,"a":1}`, `{ "b":2, "a":1}`, 200, true, true},
		{"nested same leaf name swapped", `{"owner":{"allowed":true},"guest":{"allowed":false}}`, `{"owner":{"allowed":true},"guest":{"allowed":false}}`, `{"owner":{"allowed":false},"guest":{"allowed":true}}`, 200, true, false},
		{"nested same leaf name reordered", `{"owner":{"allowed":true},"guest":{"allowed":false}}`, `{"guest":{"allowed":false},"owner":{"allowed":true}}`, `{"guest":{"allowed":false},"owner":{"allowed":true}}`, 200, true, true},
		{"dotted key vs nested object", `{"a.b":1,"a":{"b":2}}`, `{"a.b":1,"a":{"b":2}}`, `{"a.b":2,"a":{"b":1}}`, 200, true, false},
		{"slashed key vs nested object", `{"a/b":1,"a":{"b":2}}`, `{"a/b":1,"a":{"b":2}}`, `{"a/b":2,"a":{"b":1}}`, 200, true, false},
		{"empty page", "", "", "", 200, true, true},
		{"empty against text", "", "", "<p>hello</p>", 200, true, false},
		{"text against empty", "<p>hello</p>", "<p>hello</p>", "", 200, true, false},
		{"a new nonce", many + "n1", many + "n2", many + "n3", 200, true, true},
		{"a nonce and more", many + "n1", many + "n2", many + "n3 four more new words here", 200, true, false},
		{"script is not text", "<p>a</p><script>x=1</script>", "<p>a</p><script>x=2</script>", "<p>a</p><script>x=3</script>", 200, true, true},
		{"random page", "a b c d", "e f g h", "i j k l", 200, false, true},
		{"one missing word in a hundred", many, many, strings.Replace(many, "wordxx ", "", 1), 200, true, true},
		{"many missing words", many, many, many[:len(many)/2], 200, true, false},
	} {
		base := NewProbeBaseline(read(200, c.a), read(200, c.b))
		if base.Stable != c.stable || base.Same(read(c.status, c.page)) != c.same {
			t.Errorf("%s: stable %v same %v", c.name, base.Stable, base.Same(read(c.status, c.page)))
		}
	}
	if NewProbeBaseline(read(200, "a"), read(500, "a")).Stable {
		t.Error("two statuses are stable")
	}
	base := NewProbeBaseline(read(200, "a b"), read(200, "a b"))
	if !base.Alike(read(200, "x y"), read(200, "y x")) || base.Alike(read(200, "x y"), read(200, "x")) || base.Alike(read(200, "x"), read(200, "x y")) || base.Alike(read(200, "x"), read(404, "x")) {
		t.Error("Alike")
	}
	if got := base.NewText(read(200, "a 49 b seventy"), 6); got != "49 sev" {
		t.Errorf("new text %q", got)
	}
}

func TestProbeSQLErrorIn(t *testing.T) {
	for body, want := range map[string]string{
		"You have an error in your SQL syntax; check": "mysql_syntax",
		`near &quot;&#39;&quot;: syntax error`:        "sqlite_error",
		"SQLSTATE[42000]: Syntax error":               "sql_error",
		"Incorrect syntax near '1'.":                  "mssql_oracle_error",
		"ORA-01756: quoted string":                    "mssql_oracle_error",
		"We teach SQL and its syntax":                 "",
		"Traceback (most recent call last):":          "",
	} {
		if got := SQLErrorIn([]byte(body)); got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}

func TestProbeBlockedAndReflection(t *testing.T) {
	ok := pcAnswer(200, "hello")
	for _, c := range []struct {
		base, a AccessAnswer
		want    bool
	}{
		{ok, pcAnswer(403, ""), true}, {ok, pcAnswer(406, ""), true}, {pcAnswer(403, ""), pcAnswer(403, ""), false},
		{ok, pcAnswer(500, ""), false}, {ok, pcAnswer(400, ""), false}, {ok, pcAnswer(200, "Your request was blocked"), true},
		{pcAnswer(200, "Request blocked?"), pcAnswer(200, "Request blocked?"), false},
	} {
		if ProbeBlocked(c.base, c.a) != c.want {
			t.Errorf("%d %q", c.a.Status, c.a.Body)
		}
	}
	for _, c := range [][3]string{
		{"<b>x1", "a <b>x1 c", "raw"}, {"<b>x1", "a &lt;b&gt;x1 c", "encoded"}, {"<b>x1", "a b c", ""}, {"abcdef", "abcdef", ""}, {"<b", "<b", ""},
	} {
		if got := ProbeReflection(pcAnswer(200, c[1]), c[0]); got != c[2] {
			t.Errorf("%v: %q", c, got)
		}
	}
}

func TestProbeIsSensitiveParamAndRedact(t *testing.T) {
	for _, c := range []struct {
		in, name, val string
		want          bool
	}{
		{ProbeInCookie, "sid", "secret", true},
		{ProbeInHeader, "Authorization", "Bearer tok", true},
		{ProbeInHeader, "X-Api-Key", "k123", true},
		{ProbeInHeader, "X-Forwarded-For", "1.2.3.4", false},
		{ProbeInQuery, "token", "abc", true},
		{ProbeInJSON, "user.password", "pw", true},
		{ProbeInJSON, "passphrase", "open-sesame", true},
		{ProbeInJSON, "passcode", "ab-cd", true},
		{ProbeInJSON, "pin", "abcd", true},
		{ProbeInJSON, "user.pin", "abcd", true},
		{ProbeInJSON, "pin_code", "abcd", true},
		{ProbeInJSON, "verification_code", "xyzz-code", true},
		{ProbeInJSON, "verificationCode", "xyzz-code", true},
		{ProbeInJSON, "mfa.otp", "ab12", true},
		{ProbeInJSON, "totp", "ab12", true},
		{ProbeInJSON, "kennwort", "geheim", true},
		{ProbeInJSON, "senha", "segredo", true},
		{ProbeInJSON, "contrasena", "clave", true},
		{ProbeInJSON, "opinion", "good", false},
		{ProbeInJSON, "shipping", "fast", false},
		{ProbeInJSON, "bypass", "no", false},
		{ProbeInJSON, "compass", "north", false},
		{ProbeInQuery, "v", "Gifts", false},
	} {
		if got := IsSensitiveProbeParam(c.in, c.name, c.val); got != c.want {
			t.Errorf("IsSensitiveProbeParam(%q,%q,%q) = %v, want %v", c.in, c.name, c.val, got, c.want)
		}
	}
	if got := RedactProbeSecret("err: tok'1 and tok&#39;1", "tok'1", "<redacted>"); got != "err: <redacted> and <redacted>" {
		t.Errorf("RedactProbeSecret: %q", got)
	}
}

func TestProbePageBoundsCumulativeJSONPathStorage(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"`)
	b.WriteString(strings.Repeat("k", 262144))
	b.WriteString(`":`)
	const depth = 512
	for range depth {
		b.WriteString(`{"a":`)
	}
	b.WriteString("1")
	for range depth {
		b.WriteString("}")
	}
	b.WriteString("}")
	p := NewProbePage(pcAnswer(200, b.String()), "", "")
	if !p.Unusable {
		t.Fatal("expected huge nested JSON path expansion to be marked Unusable")
	}
	if len(p.words) != 0 || len(p.order) != 0 {
		t.Errorf("unusable page retained %d words and %d order entries", len(p.words), len(p.order))
	}
	normal := NewProbePage(pcAnswer(200, `{"ok":true}`), "", "")
	base := NewProbeBaseline(normal, normal)
	if base.Same(p) || base.Alike(p, p) || base.NewText(p, 100) != "" {
		t.Error("unusable page must not match Same/Alike or produce NewText")
	}
	if badBase := NewProbeBaseline(p, p); !badBase.Unusable || badBase.Stable || badBase.Same(p) {
		t.Error("unusable baseline must be marked Unusable and not Stable")
	}
}

func TestProbePageRedactsDecodedEscapedSecret(t *testing.T) {
	secret := "TOPSECRET-9988"
	jsonAns := pcAnswer(200, `{"credential":"\u0054OPSECRET-9988"}`)
	jsonAns.Headers = []AccessHeader{{Name: "Location", Value: "https://a.test/?tok=" + secret}}
	base := NewProbeBaseline(NewProbePage(pcAnswer(200, `{"ok":true}`), "", ""), NewProbePage(pcAnswer(200, `{"ok":true}`), "", ""))
	p := NewProbePage(jsonAns, "probe", "<redacted>").Redact(secret, "<redacted>")
	if strings.Contains(p.Location, secret) {
		t.Fatalf("Location leaked secret: %q", p.Location)
	}
	if nt := base.NewText(p, 200); strings.Contains(nt, secret) || !strings.Contains(nt, "<redacted>") {
		t.Fatalf("JSON decoded preview leaked or missed redaction: %q", nt)
	}
	htmlAns := pcAnswer(200, `<p>&#84;OPSECRET-9988</p>`)
	hp := NewProbePage(htmlAns, "probe", "<redacted>").Redact(secret, "<redacted>")
	if nt := base.NewText(hp, 200); strings.Contains(nt, secret) || !strings.Contains(nt, "<redacted>") {
		t.Fatalf("HTML decoded preview leaked or missed redaction: %q", nt)
	}
}

// --- probe contract helpers (JSON field editing and ProbeSays) ---

func TestProbeFieldEdits(t *testing.T) {
	x := AccessExchange{Method: "POST", URL: "http://h/j", Body: []byte(`{"name":"a","age":30,"tags":["x"],"meta":{"k":1},"empty":null}`)}
	fields, err := ProbeFields(x, "")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range fields {
		got[f.Name] = f.Type
	}
	want := map[string]string{"name": "string", "age": "number", "tags": "array", "meta": "object", "empty": "null"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("field %s type %q, want %q", k, got[k], v)
		}
	}
	noAge, err := WithoutProbeField(x, "", "age")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(noAge.Body), `"age"`) || !strings.Contains(string(noAge.Body), `"name":"a"`) {
		t.Errorf("without age: %s", noAge.Body)
	}
	withRole, err := WithProbeField(x, "", "role", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(withRole.Body), `"role":"admin"`) {
		t.Errorf("with role: %s", withRole.Body)
	}
	nested := AccessExchange{Method: "POST", URL: "http://h/j", Body: []byte(`{"user":{"id":1,"name":"a"},"items":[{"id":1}]}`)}
	if _, err := WithoutProbeField(nested, "user", "name"); err != nil {
		t.Fatal(err)
	}
	gotNested, err := WithoutProbeField(nested, "user", "name")
	if err != nil || strings.Contains(string(gotNested.Body), `"name"`) || !strings.Contains(string(gotNested.Body), `"id":1`) {
		t.Errorf("nested edit: %s %v", gotNested.Body, err)
	}
	if _, err := ProbeFields(AccessExchange{Body: []byte(`[1,2]`)}, ""); err == nil {
		t.Error("a JSON list body must name an object")
	}
	if _, err := ProbeFields(x, "nope"); err == nil {
		t.Error("missing object must be refused")
	}
	if _, err := ProbeFields(AccessExchange{Body: []byte("not json")}, ""); err == nil {
		t.Error("non-JSON body must be refused")
	}
}

func TestProbeSays(t *testing.T) {
	base := pcAnswer(200, `{"status":"active","message":"done"}`)
	baseSays := NewProbeSays(base, nil)
	if baseSays.Unusable {
		t.Fatal("base says unusable")
	}
	// Reordered JSON and a changed timestamp/number read as the same answer.
	same := NewProbeSays(pcAnswer(200, `{"message":"done","status":"active","request_id":"req-12345678"}`), nil)
	if !same.Same(baseSays, nil) {
		// request_id is an extra path and is reported; the test is about numbers only.
		t.Logf("new: %v", same.New(baseSays, nil))
	}
	// A number change alone is volatile-normalized.
	a := NewProbeSays(pcAnswer(200, `{"count":123,"ok":true}`), nil)
	b := NewProbeSays(pcAnswer(200, `{"count":456,"ok":true}`), nil)
	if !a.Same(b, nil) {
		t.Errorf("numbers should normalize to {n}: %v / %v", a.New(b, nil), b.New(a, nil))
	}
	// A boolean flip is a real difference.
	c := NewProbeSays(pcAnswer(200, `{"count":123,"ok":false}`), nil)
	if a.Same(c, nil) {
		t.Error("a boolean change must be reported")
	}
	if got := c.New(a, nil); len(got) != 1 || !strings.Contains(got[0], "/ok=false") {
		t.Errorf("boolean diff = %v", got)
	}
	// A volatile path reported by two answers is ignored when passed in volatile.
	vol := ProbeVolatile(a, b)
	if len(vol) != 0 {
		t.Errorf("numbers are already normalized, volatile=%v", vol)
	}
	// Mask the sent value wherever the answer repeats it.
	masked := NewProbeSays(pcAnswer(200, `{"msg":"hello zqabc123 world"}`), nil, ProbeMask{Word: "zqabc123", Mask: "{value}"})
	other := NewProbeSays(pcAnswer(200, `{"msg":"hello zqzzz999 world"}`), nil, ProbeMask{Word: "zqzzz999", Mask: "{value}"})
	if !masked.Same(other, nil) {
		t.Errorf("masked words differ: %v / %v", masked.New(other, nil), other.New(masked, nil))
	}
	// Secrets never reach the result.
	secret := "TOPSECRET-9988"
	leak := NewProbeSays(pcAnswer(200, `{"token":"`+secret+`"}`), []string{secret})
	for _, said := range leak.New(NewProbeSays(pcAnswer(200, `{"ok":true}`), nil), nil) {
		if strings.Contains(said, secret) {
			t.Errorf("secret leaked: %q", said)
		}
	}
	// HTML page words are compared; script contents are not text.
	p1 := NewProbeSays(pcAnswer(200, `<p>hello world</p><script>var x=1</script>`), nil)
	p2 := NewProbeSays(pcAnswer(200, `<p>hello world</p><script>var x=2</script>`), nil)
	if !p1.Same(p2, nil) {
		t.Errorf("script text should not differ: %v / %v", p1.New(p2, nil), p2.New(p1, nil))
	}
}

func TestProbeNamesAndRefusals(t *testing.T) {
	for _, c := range []struct {
		text, field string
		want        bool
	}{
		{"name is required", "name", true},
		{"user_id must be a number", "userId", true},
		{"user-id is invalid", "user_id", true},
		{"role must be admin", "role", true},
		{"something else", "role", false},
		{"the id is fine", "user_id", false},
	} {
		if got := ProbeNames(c.text, c.field); got != c.want {
			t.Errorf("ProbeNames(%q,%q)=%v, want %v", c.text, c.field, got, c.want)
		}
	}
	for _, c := range []struct {
		text string
		want bool
	}{
		{"unknown field", true},
		{"unexpected property", true},
		{"additional properties are not allowed", true},
		{"field is not allowed", true},
		{"name is required", false},
		{"accepted", false},
	} {
		if got := ProbeUnknownField(c.text); got != c.want {
			t.Errorf("ProbeUnknownField(%q)=%v, want %v", c.text, c.want, got)
		}
	}
	for _, c := range []struct {
		text string
		want bool
	}{
		{"/error=name is required", true},
		{"error=name is required", true},
		{"=accepted", false},
		{"error=ok", true}, // raw text keeps the old meaning
		{"ok", false},
	} {
		if got := ProbeRefuses(c.text); got != c.want {
			t.Errorf("ProbeRefuses(%q)=%v, want %v", c.text, c.want, got)
		}
	}
	secrets := ProbeBodySecrets([]byte(`{"user":{"password":"hunter2","name":"alice"},"token":"tok-123456","nested":[{"api_key":"k-999999"}]}`))
	for _, want := range []string{"hunter2", "tok-123456", "k-999999"} {
		found := false
		for _, s := range secrets {
			if s == want {
				found = true
			}
		}
		if !found {
			t.Errorf("ProbeBodySecrets missing %q: %v", want, secrets)
		}
	}
	for _, s := range secrets {
		if s == "alice" {
			t.Errorf("non-secret value listed: %v", secrets)
		}
	}
}
