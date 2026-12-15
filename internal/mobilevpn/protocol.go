// Package mobilevpn defines the pure wire protocol spoken between the
// Obsidra Android companion's VPN service and a host relay.
//
// This file is deliberately parser-only: it performs no dialing, TLS,
// recording, or lifecycle work; the relay that uses it lives in relay.go and
// the server-side lifecycle lives in server/mobile_vpn.go.
//
// Wire framing (ported from Baiz, AGPL-3.0; see server/mobilecompanion/NOTICE):
//
//	BAIZ-TCP <token> <ip> <port>\n      + raw TCP stream to <ip>:<port>
//	BAIZ-EVENT <token> <b64url-json>\n   host replies exactly "OK\n"
//
// token is 32 random bytes as 64 lowercase hex chars; event JSON is unpadded
// raw-URL base64 encoding of a JSON object (at most 16 KiB decoded).
package mobilevpn

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

const (
	// TCPPrefix starts a relayed TCP stream header.
	TCPPrefix = "BAIZ-TCP"
	// EventPrefix starts a JSON telemetry event header.
	EventPrefix = "BAIZ-EVENT"
	// OKReply is the exact one-line acknowledgement a host writes for an
	// accepted BAIZ-EVENT; the companion treats a first byte of 'O' as ack.
	OKReply = "OK\n"

	// MaxHeaderLine bounds the first line of a connection (including newline),
	// matching the upstream relay's 24 KiB ReadSlice limit.
	MaxHeaderLine = 24 << 10
	// MaxEventJSON bounds the decoded JSON body of a BAIZ-EVENT.
	MaxEventJSON = 16 << 10
	// MaxConnections is the upstream relay's per-listener connection cap.
	MaxConnections = 128
	// TokenHexLen is the exact length of a relay token (32 random bytes hex).
	TokenHexLen = 64
)

var (
	// ErrInvalidHeader means the first line is malformed, has the wrong number
	// of fields, is over MaxHeaderLine, or names an unknown kind.
	ErrInvalidHeader = errors.New("mobilevpn: invalid header line")
	// ErrInvalidToken means the token is not 64 lowercase hex chars.
	ErrInvalidToken = errors.New("mobilevpn: invalid token")
	// ErrInvalidTarget means the BAIZ-TCP <ip> or <port> is invalid.
	ErrInvalidTarget = errors.New("mobilevpn: invalid target")
	// ErrInvalidEvent means a BAIZ-EVENT payload is not valid unpadded base64url
	// JSON (or exceeds MaxEventJSON).
	ErrInvalidEvent = errors.New("mobilevpn: invalid event")
)

// Header is one parsed first line from a companion connection.
type Header struct {
	// Kind is TCPPrefix or EventPrefix.
	Kind string
	// Token is the authenticated session token (see TokensEqual).
	Token string
	// IP and Port are the TCP destination for Kind == TCPPrefix.
	IP   string
	Port int
	// Event is the decoded JSON object for Kind == EventPrefix.
	Event map[string]any
}

// ValidToken reports whether token has the exact upstream token shape:
// 32 bytes rendered as 64 lowercase hex characters.
func ValidToken(token string) bool {
	if len(token) != TokenHexLen {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// TokensEqual compares two tokens in constant time. A malformed candidate is
// not compared; callers should treat false as an unauthenticated connection.
func TokensEqual(provided, expected string) bool {
	if !ValidToken(provided) || !ValidToken(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

// ParseHeaderLine parses one newline-terminated first line exactly as the
// upstream relay does: line must include its trailing '\n' (a '\r' before it is
// tolerated), fit within MaxHeaderLine bytes, have at least three
// whitespace-separated fields, and carry a valid token.
//
// It never authenticates the token against a session; callers must compare it
// with a registered session using TokensEqual.
func ParseHeaderLine(line []byte) (Header, error) {
	var h Header
	if len(line) == 0 || len(line) > MaxHeaderLine {
		return h, ErrInvalidHeader
	}
	text := strings.TrimRight(string(line), "\r\n")
	fields := strings.Fields(text)
	if len(fields) < 3 {
		return h, ErrInvalidHeader
	}
	if !ValidToken(fields[1]) {
		return h, ErrInvalidToken
	}
	h.Token = fields[1]
	switch fields[0] {
	case EventPrefix:
		if len(fields) != 3 {
			return h, ErrInvalidHeader
		}
		event, err := DecodeEvent(fields[2])
		if err != nil {
			return h, err
		}
		h.Kind = EventPrefix
		h.Event = event
		return h, nil
	case TCPPrefix:
		if len(fields) != 4 {
			return h, ErrInvalidHeader
		}
		if net.ParseIP(fields[2]) == nil {
			return h, ErrInvalidTarget
		}
		port, err := parsePort(fields[3])
		if err != nil {
			return h, ErrInvalidTarget
		}
		h.Kind = TCPPrefix
		h.IP = fields[2]
		h.Port = port
		return h, nil
	default:
		return h, ErrInvalidHeader
	}
}

func parsePort(raw string) (int, error) {
	if raw == "" {
		return 0, ErrInvalidTarget
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, ErrInvalidTarget
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return 0, ErrInvalidTarget
	}
	return n, nil
}

// DecodeEvent decodes the unpadded raw-URL-base64 JSON object of a BAIZ-EVENT.
// Padding, non-object JSON, malformed JSON, and bodies over MaxEventJSON are
// rejected.
func DecodeEvent(encoded string) (map[string]any, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) == 0 || len(raw) > MaxEventJSON {
		return nil, ErrInvalidEvent
	}
	var event map[string]any
	if err := json.Unmarshal(raw, &event); err != nil || event == nil {
		return nil, ErrInvalidEvent
	}
	return event, nil
}

// EncodeEventLine renders a BAIZ-EVENT line for tests and host-side probes:
// "BAIZ-EVENT <token> <base64url(json)>\n". It rejects oversized events.
func EncodeEventLine(token string, event map[string]any) ([]byte, error) {
	if !ValidToken(token) {
		return nil, ErrInvalidToken
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return nil, fmt.Errorf("mobilevpn: encode event: %w", err)
	}
	if len(raw) > MaxEventJSON {
		return nil, ErrInvalidEvent
	}
	return []byte(EventPrefix + " " + token + " " + base64.RawURLEncoding.EncodeToString(raw) + "\n"), nil
}

// EncodeTCPLine renders a BAIZ-TCP first line:
// "BAIZ-TCP <token> <ip> <port>\n". The raw stream follows immediately.
func EncodeTCPLine(token, ip string, port int) ([]byte, error) {
	if !ValidToken(token) {
		return nil, ErrInvalidToken
	}
	if net.ParseIP(ip) == nil {
		return nil, ErrInvalidTarget
	}
	if port < 1 || port > 65535 {
		return nil, ErrInvalidTarget
	}
	return []byte(TCPPrefix + " " + token + " " + ip + " " + strconv.Itoa(port) + "\n"), nil
}
