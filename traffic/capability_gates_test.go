package traffic

import (
	"context"
	"testing"
	"time"
)

func TestParseCapabilityGateBody(t *testing.T) {
	cases := []struct {
		body          string
		wantCode      string
		wantPrincipal string
	}{
		{`{"error":"registrar_only"}`, "registrar_only", ""},
		{`{"error":"no_standing"}`, "no_standing", ""},
		{`{"error":"adviser_not_accredited"}`, "adviser_not_accredited", ""},
		{`{"error":"insufficient_role","required":"org_admin"}`, "insufficient_role", "org_admin"},
		{`{"error":"feature_not_available_on_plan","required_plan":"enterprise"}`, "feature_not_available_on_plan", "enterprise"},
		{`{"error":"invalid_json"}`, "", ""},
		{`{"error":"validation_failed","field":"email"}`, "", ""},
		{`{"error":"invalid_credentials"}`, "", ""},
		{`{"error":"email_taken"}`, "", ""},
		{`{"error":"unauthorized"}`, "", ""},
		{`not json`, "", ""},
	}
	for _, c := range cases {
		code, principal := parseCapabilityGateBody([]byte(c.body))
		if code != c.wantCode || principal != c.wantPrincipal {
			t.Fatalf("parse(%s) = (%q,%q), want (%q,%q)", c.body, code, principal, c.wantCode, c.wantPrincipal)
		}
	}
}

func TestCapturedCapabilityGatesEndToEnd(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()
	tr.record(newFlow("saas.example.com", "POST", "/org/export",
		[]byte(`{"x":1}`), []byte(`{"error":"org_admin_required","required":"org_admin"}`),
		withRespType("application/json"), withStatus(403)))
	tr.record(newFlow("saas.example.com", "GET", "/login",
		nil, []byte(`{"error":"invalid_credentials"}`), withRespType("application/json"), withStatus(401)))
	tr.record(newFlow("saas.example.com", "GET", "/ok", nil, []byte(`{"ok":true}`), withRespType("application/json"), withStatus(200)))

	gates, err := tr.CapturedCapabilityGates(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(gates) != 1 || gates[0].GateCode != "org_admin_required" || gates[0].Principal != "org_admin" {
		t.Fatalf("gates = %+v", gates)
	}
}

func TestParseSeededPrincipalBodies(t *testing.T) {
	ident, code := parseSeededPrincipalBodies(
		[]byte(`{"email":"alpha@example.com","password":"x"}`),
		[]byte(`{"error":"email_taken"}`))
	if ident != "alpha@example.com" || code != "email_taken" {
		t.Fatalf("parse = (%q,%q)", ident, code)
	}
	// Prose form: group 1 of the prose pattern is the noun ("email"), so the
	// oracle code must normalize to already_registered (TR-17), never "email".
	ident, code = parseSeededPrincipalBodies(
		[]byte(`{"username":"admin@corp.example"}`),
		[]byte(`{"detail":"email already registered"}`))
	if ident != "admin@corp.example" || code != "already_registered" {
		t.Fatalf("prose parse = (%q,%q), want already_registered", ident, code)
	}
	// Not an oracle
	if ident, _ := parseSeededPrincipalBodies([]byte(`{"email":"a@b.co"}`), []byte(`{"error":"invalid_password"}`)); ident != "" {
		t.Fatal("non-oracle response produced an identifier")
	}
}

func TestCapturedSeededPrincipalsEndToEnd(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()
	tr.record(newFlow("app.example.com", "POST", "/signup",
		[]byte(`{"email":"existing@corp.example","password":"x"}`),
		[]byte(`{"error":"email_taken"}`), withRespType("application/json"), withStatus(409)))
	tr.record(newFlow("app.example.com", "POST", "/signup",
		[]byte(`{"email":"new@corp.example","password":"x"}`),
		[]byte(`{"account":{"id":"a1"}}`), withRespType("application/json"), withStatus(201)))

	ps, err := tr.CapturedSeededPrincipals(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 1 || ps[0].Identifier != "existing@corp.example" {
		t.Fatalf("principals = %+v", ps)
	}
}

func TestCapturedCapabilityGatesGzipAndNewestLastSeen(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()

	gz := gzipBytesForTest(t, []byte(`{"error":"org_admin_required","required":"org_admin"}`))
	olderTS := time.Now().Add(-10 * time.Minute).Unix()
	newerTS := time.Now().Add(-1 * time.Minute).Unix()

	for _, row := range []struct {
		id string
		ts int64
	}{
		{"gate-old", olderTS},
		{"gate-new", newerTS},
	} {
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, row.id, row.ts, "saas.gzip.test", "POST", "/org/export", "https://saas.gzip.test/org/export", 403, "application/json", 0, len(gz), ""); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, row.id, "POST /org/export HTTP/1.1\nHost: saas.gzip.test\n", nil,
			"HTTP 403\nContent-Type: application/json\nContent-Encoding: gzip\n", gz); err != nil {
			t.Fatal(err)
		}
	}

	gates, err := tr.CapturedCapabilityGates(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(gates) != 1 || gates[0].GateCode != "org_admin_required" || gates[0].Principal != "org_admin" {
		t.Fatalf("gates = %+v, want 1 org_admin_required gate", gates)
	}
	if gates[0].LastSeen.Unix() != newerTS {
		t.Fatalf("LastSeen = %d, want newest %d (older was %d)", gates[0].LastSeen.Unix(), newerTS, olderTS)
	}
}

func TestCapturedSeededPrincipalsGzipAndNewestLastSeen(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()

	gz := gzipBytesForTest(t, []byte(`{"error":"email_taken"}`))
	req := []byte(`{"email":"seeded@gzip.test","password":"x"}`)
	olderTS := time.Now().Add(-10 * time.Minute).Unix()
	newerTS := time.Now().Add(-1 * time.Minute).Unix()

	for _, row := range []struct {
		id string
		ts int64
	}{
		{"seed-old", olderTS},
		{"seed-new", newerTS},
	} {
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, row.id, row.ts, "app.gzip.test", "POST", "/signup", "https://app.gzip.test/signup", 409, "application/json", len(req), len(gz), ""); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, row.id, "POST /signup HTTP/1.1\nHost: app.gzip.test\n", req,
			"HTTP 409\nContent-Type: application/json\nContent-Encoding: gzip\n", gz); err != nil {
			t.Fatal(err)
		}
	}

	ps, err := tr.CapturedSeededPrincipals(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 1 || ps[0].Identifier != "seeded@gzip.test" || ps[0].OracleCode != "email_taken" {
		t.Fatalf("principals = %+v, want 1 seeded@gzip.test", ps)
	}
	if ps[0].LastSeen.Unix() != newerTS {
		t.Fatalf("LastSeen = %d, want newest %d (older was %d)", ps[0].LastSeen.Unix(), newerTS, olderTS)
	}
}
