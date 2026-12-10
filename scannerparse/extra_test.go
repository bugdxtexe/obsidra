package scannerparse

import "testing"

func TestParseFFUFJSON(t *testing.T) {
	data := []byte(`{"command":"ffuf -u https://example.com/FUZZ -of json","results":[
		{"status":200,"length":1234,"words":42,"lines":17,"content-type":"text/html; charset=UTF-8","url":"https://example.com/admin","host":"example.com","position":3,"error":""},
		{"status":403,"length":280,"words":5,"lines":2,"content-type":"text/html","url":"https://example.com/server-status","host":"example.com:8443","position":9,"error":""},
		{"status":200,"length":55,"words":1,"lines":1,"content-type":"application/json","url":"https://example.com/api/health","host":"","position":12,"error":""}
	]}`)
	fs, err := ParseFFUFJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 {
		t.Fatalf("findings=%d want 3", len(fs))
	}
	if fs[0].RuleID != "ffuf-200" || fs[0].Severity != "info" || fs[0].Host != "example.com" {
		t.Fatalf("bad first finding: %+v", fs[0])
	}
	if fs[1].Severity != "low" || fs[1].Port != 8443 {
		t.Fatalf("bad 403 finding: %+v", fs[1])
	}
	if fs[2].Host != "example.com" {
		t.Fatalf("host should fall back to URL hostname: %+v", fs[2])
	}
}

func TestParseFFUFJSONInvalid(t *testing.T) {
	if _, err := ParseFFUFJSON([]byte(`{"nope":1}`)); err == nil {
		t.Fatal("missing results must error")
	}
	if _, err := ParseFFUFJSON([]byte(`not json`)); err == nil {
		t.Fatal("garbage must error")
	}
}

func TestParseSubfinderText(t *testing.T) {
	in := "api.example.com\nWWW.Example.COM\n\n# comment\napi.example.com\nbadline\ndeep.sub.example.com\n"
	got := ParseSubfinderText(in)
	want := []string{"api.example.com", "www.example.com", "deep.sub.example.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d]=%q want %q (all=%v)", i, got[i], want[i], got)
		}
	}
}
