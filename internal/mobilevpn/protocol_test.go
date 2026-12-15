package mobilevpn

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestProtocolConstantsMatchCompanion(t *testing.T) {
	if TCPPrefix != "BAIZ-TCP" || EventPrefix != "BAIZ-EVENT" || OKReply != "OK\n" {
		t.Fatalf("wire constants drifted: %q %q %q", TCPPrefix, EventPrefix, OKReply)
	}
	if MaxHeaderLine != 24<<10 || MaxEventJSON != 16<<10 || MaxConnections != 128 || TokenHexLen != 64 {
		t.Fatalf("limits drifted: header=%d event=%d conns=%d token=%d", MaxHeaderLine, MaxEventJSON, MaxConnections, TokenHexLen)
	}
}

func TestParseTCPHeader(t *testing.T) {
	h, err := ParseHeaderLine([]byte("BAIZ-TCP " + testToken + " 93.184.216.34 443\n"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if h.Kind != TCPPrefix || h.Token != testToken || h.IP != "93.184.216.34" || h.Port != 443 || h.Event != nil {
		t.Fatalf("header = %+v", h)
	}
	// CRLF and IPv6 destinations are accepted; fields are whitespace-separated.
	h, err = ParseHeaderLine([]byte("BAIZ-TCP\t" + testToken + "  2001:db8::1 8443\r\n"))
	if err != nil || h.IP != "2001:db8::1" || h.Port != 8443 {
		t.Fatalf("ipv6 header = %+v, err=%v", h, err)
	}
}

func TestParseTCPHeaderRejections(t *testing.T) {
	cases := []struct {
		name string
		line string
		want error
	}{
		{"empty", "", ErrInvalidHeader},
		{"no newline only spaces", "   \n", ErrInvalidHeader},
		{"too few fields", "BAIZ-TCP " + testToken + " 1.2.3.4\n", ErrInvalidHeader},
		{"too many fields", "BAIZ-TCP " + testToken + " 1.2.3.4 443 extra\n", ErrInvalidHeader},
		{"unknown kind", "BAIZ-UDP " + testToken + " 1.2.3.4 53\n", ErrInvalidHeader},
		{"short token", "BAIZ-TCP abc 1.2.3.4 443\n", ErrInvalidToken},
		{"uppercase token", "BAIZ-TCP " + strings.ToUpper(testToken) + " 1.2.3.4 443\n", ErrInvalidToken},
		{"token not hex", "BAIZ-TCP " + strings.Repeat("g", 64) + " 1.2.3.4 443\n", ErrInvalidToken},
		{"bad ip", "BAIZ-TCP " + testToken + " not-an-ip 443\n", ErrInvalidTarget},
		{"port zero", "BAIZ-TCP " + testToken + " 1.2.3.4 0\n", ErrInvalidTarget},
		{"port too high", "BAIZ-TCP " + testToken + " 1.2.3.4 65536\n", ErrInvalidTarget},
		{"port negative", "BAIZ-TCP " + testToken + " 1.2.3.4 -1\n", ErrInvalidTarget},
		{"port non numeric", "BAIZ-TCP " + testToken + " 1.2.3.4 44a\n", ErrInvalidTarget},
		{"missing four fields", "BAIZ-TCP " + testToken + " 1.2.3.4 +443\n", ErrInvalidTarget},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseHeaderLine([]byte(tc.line)); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	// A first line longer than MaxHeaderLine is rejected even if well-formed.
	long := "BAIZ-TCP " + testToken + " 1.2.3.4 443" + strings.Repeat(" ", MaxHeaderLine) + "\n"
	if _, err := ParseHeaderLine([]byte(long)); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("oversized line err = %v", err)
	}
	// Exactly MaxHeaderLine bytes with a newline is accepted by the parser
	// (upstream rejects only len > 24 KiB).
	base := "BAIZ-TCP " + testToken + " 1.2.3.4 443\n"
	pad := MaxHeaderLine - len(base) - 1
	h, err := ParseHeaderLine([]byte("BAIZ-TCP " + testToken + " 1.2.3.4 443" + strings.Repeat(" ", pad) + "\n"))
	if err != nil || h.Port != 443 {
		t.Fatalf("max-length header err=%v h=%+v", err, h)
	}
}

func TestParseEventHeaderAndEncodeRoundTrip(t *testing.T) {
	event := map[string]any{"kind": "status", "state": "ready", "packets": float64(12), "dropped": float64(0)}
	line, err := EncodeEventLine(testToken, event)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !bytes.HasSuffix(line, []byte("\n")) || !bytes.HasPrefix(line, []byte("BAIZ-EVENT "+testToken+" ")) {
		t.Fatalf("encoded line = %q", line)
	}
	// No '=' padding in the base64url payload.
	fields := strings.Fields(string(line))
	if len(fields) != 3 || strings.Contains(fields[2], "=") {
		t.Fatalf("encoded fields = %v", fields)
	}
	h, err := ParseHeaderLine(line)
	if err != nil {
		t.Fatalf("parse event: %v", err)
	}
	if h.Kind != EventPrefix || h.Token != testToken || h.IP != "" || h.Port != 0 {
		t.Fatalf("event header = %+v", h)
	}
	if h.Event["kind"] != "status" || h.Event["state"] != "ready" {
		t.Fatalf("event = %+v", h.Event)
	}
	// tls_check events (non-final chunk type) round-trip too.
	line, err = EncodeEventLine(testToken, map[string]any{"kind": "tls_check", "nonce": strings.Repeat("a", 32), "success": true, "detail": "ok"})
	if err != nil {
		t.Fatal(err)
	}
	h, err = ParseHeaderLine(line)
	if err != nil || h.Event["success"] != true || h.Event["kind"] != "tls_check" {
		t.Fatalf("tls_check event = %+v, err=%v", h.Event, err)
	}
}

func TestParseEventRejections(t *testing.T) {
	good := base64.RawURLEncoding.EncodeToString([]byte(`{"kind":"status"}`))
	cases := []struct {
		name string
		line string
		want error
	}{
		{"malformed base64", "BAIZ-EVENT " + testToken + " !!!\n", ErrInvalidEvent},
		{"padded base64", "BAIZ-EVENT " + testToken + " " + base64.URLEncoding.EncodeToString([]byte(`{"kind":"status"}`)) + "\n", ErrInvalidEvent},
		{"empty payload", "BAIZ-EVENT " + testToken + " \n", ErrInvalidHeader},
		{"non-json", "BAIZ-EVENT " + testToken + " " + base64.RawURLEncoding.EncodeToString([]byte("nope")) + "\n", ErrInvalidEvent},
		{"json array not object", "BAIZ-EVENT " + testToken + " " + base64.RawURLEncoding.EncodeToString([]byte(`[1,2]`)) + "\n", ErrInvalidEvent},
		{"json null", "BAIZ-EVENT " + testToken + " " + base64.RawURLEncoding.EncodeToString([]byte(`null`)) + "\n", ErrInvalidEvent},
		{"oversized event", "BAIZ-EVENT " + testToken + " " + base64.RawURLEncoding.EncodeToString([]byte(`{"x":"`+strings.Repeat("a", MaxEventJSON)+`"}`)) + "\n", ErrInvalidEvent},
		{"event extra field", "BAIZ-EVENT " + testToken + " " + good + " extra\n", ErrInvalidHeader},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseHeaderLine([]byte(tc.line)); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	// A valid empty JSON object is accepted. Token comparison against a
	// registered session is the caller's job, not the parser's.
	emptyLine := "BAIZ-EVENT " + testToken + " " + base64.RawURLEncoding.EncodeToString([]byte(`{}`)) + "\n"
	h, err := ParseHeaderLine([]byte(emptyLine))
	if err != nil || h.Event == nil || len(h.Event) != 0 || h.Token != testToken {
		t.Fatalf("empty object event = %+v, err=%v", h, err)
	}
	// A well-formed event naming a different (valid-shape) token still parses;
	// rejecting it is the caller's TokensEqual check.
	other := "BAIZ-EVENT " + strings.Repeat("0", 64) + " " + good + "\n"
	if h, err := ParseHeaderLine([]byte(other)); err != nil || h.Token != strings.Repeat("0", 64) {
		t.Fatalf("other-token event parse = %+v err=%v", h, err)
	}
}

func TestTokensEqualConstantTimeShape(t *testing.T) {
	if !TokensEqual(testToken, testToken) {
		t.Fatal("identical tokens not equal")
	}
	if TokensEqual(testToken, strings.Repeat("0", 64)) {
		t.Fatal("different tokens compared equal")
	}
	// Malformed inputs never compare equal, including two identical malformed ones.
	if TokensEqual("abc", "abc") || TokensEqual("", "") || TokensEqual(strings.ToUpper(testToken), strings.ToUpper(testToken)) {
		t.Fatal("malformed tokens compared equal")
	}
}

func TestEncodeRejectsInvalid(t *testing.T) {
	if _, err := EncodeEventLine("bad", map[string]any{"k": "v"}); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("encode event bad token err = %v", err)
	}
	if _, err := EncodeEventLine(testToken, map[string]any{"x": strings.Repeat("a", MaxEventJSON)}); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("encode oversized event err = %v", err)
	}
	if _, err := EncodeTCPLine("bad", "1.2.3.4", 443); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("encode tcp bad token err = %v", err)
	}
	if _, err := EncodeTCPLine(testToken, "not-ip", 443); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("encode tcp bad ip err = %v", err)
	}
	if _, err := EncodeTCPLine(testToken, "1.2.3.4", 0); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("encode tcp bad port err = %v", err)
	}
	line, err := EncodeTCPLine(testToken, "1.2.3.4", 443)
	if err != nil || string(line) != "BAIZ-TCP "+testToken+" 1.2.3.4 443\n" {
		t.Fatalf("encoded tcp = %q, err=%v", line, err)
	}
}
