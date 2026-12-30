package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync"
)

// ErrPollLoopDetected is returned when a worker repeats identical read-only polls
// interleaved with sleep instead of escalating, so a hung-on-the-target run does not
// burn its whole budget polling the same endpoint.
var ErrPollLoopDetected = errors.New("polling loop detected: repeated identical read-only polls with sleep; stop polling and change approach or record what you have as a fact")

const pollLoopRepeatThreshold = 3
const pollLoopNoSleepThreshold = 6
const pollLoopWaitRepeatThreshold = 12

var (
	bashSleepRe      = regexp.MustCompile(`(?i)(?:^|[;&|\s])sleep\s+[0-9]+`)
	bashOnlySleepRe  = regexp.MustCompile(`(?i)^\s*(?:sleep\s+[0-9]+(?:\s*[;&|]+\s*)?)+\s*$`)
	bashMutateHintRe = regexp.MustCompile(`(?i)(?:^|\s)(?:-X|--request)\s*=*\s*["']?(?:POST|PUT|PATCH|DELETE)\b|(?:-d|--data|--data-raw|--data-binary|-F|--form)(?:\s|=)`)
	untrustedFenceRe = regexp.MustCompile(`(?m)^<<<(?:END_)?UNTRUSTED_OUTPUT [^\r\n]+>>>>\r?\n?`)
)

type pollLoopDetector struct {
	mu             sync.Mutex
	pending        map[string]string // toolUseID -> canonical read-only poll signature
	lastSig        string
	lastRespHash   string
	sawSleep       bool
	repeats        int
	noSleepRepeats int
}

func newPollLoopDetector() *pollLoopDetector {
	return &pollLoopDetector{pending: map[string]string{}}
}

func (d *pollLoopDetector) onToolUse(toolUseID, toolName, inputJSON string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if strings.EqualFold(toolName, "Sleep") {
		d.sawSleep = true
		return
	}
	if toolName == "Bash" {
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		cmd := strings.TrimSpace(in.Command)
		if bashSleepRe.MatchString(cmd) {
			d.sawSleep = true
			if bashOnlySleepRe.MatchString(cmd) {
				return
			}
		}
		if cmd == "" || bashMutateHintRe.MatchString(cmd) {
			d.reset()
			return
		}
		d.pending[toolUseID] = "Bash:" + strings.Join(strings.Fields(cmd), " ")
		return
	}
	if toolName == "WebFetch" {
		var in struct {
			URL    string `json:"url"`
			Method string `json:"method"`
		}
		_ = json.Unmarshal([]byte(inputJSON), &in)
		if m := strings.ToUpper(strings.TrimSpace(in.Method)); m != "" && m != "GET" && m != "HEAD" {
			d.reset()
			return
		}
		d.pending[toolUseID] = "WebFetch:" + strings.TrimSpace(in.URL)
		return
	}
	if isReadOnlyPollTool(toolName) {
		d.pending[toolUseID] = "Poll:" + toolName + ":" + canonicalPollInput(inputJSON)
		return
	}
	// Any other tool (record_fact, report_finding, ...) breaks the polling streak.
	d.reset()
}

// isReadOnlyPollTool covers MCP status/balance/price pollers and the mailbox
// reader. These tools do not use Bash, so the old detector reset the streak on
// every one of them; a worker waiting on an SMS/email provider could therefore
// spin hundreds of identical get_status calls.
func isReadOnlyPollTool(name string) bool {
	l := strings.ToLower(strings.TrimSpace(name))
	if l == "obsidra_mail" {
		return true
	}
	if !strings.HasPrefix(l, "mcp__") {
		return false
	}
	for _, needle := range []string{"get_status", "get_balance", "get_prices", "get_services", "get_countries", "poll_status", "wait_status"} {
		if strings.Contains(l, needle) {
			return true
		}
	}
	return strings.HasSuffix(l, "__status")
}

func canonicalPollInput(inputJSON string) string {
	var v any
	if json.Unmarshal([]byte(inputJSON), &v) == nil {
		if b, err := json.Marshal(v); err == nil {
			return string(b)
		}
	}
	return strings.Join(strings.Fields(inputJSON), " ")
}

// isExpectedWaitPollResult recognizes the normal OTP/SMS provider states while
// a code is still in flight. These are not progress-free target failures.
func isExpectedWaitPollResult(output string) bool {
	u := strings.ToUpper(strings.TrimSpace(output))
	for _, status := range []string{"WAIT_CODE", "WAIT_RETRY", "WAIT_RESEND"} {
		if strings.Contains(u, status) {
			return true
		}
	}
	return false
}

func (d *pollLoopDetector) onToolResult(toolUseID, output string, isError bool) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	sig, ok := d.pending[toolUseID]
	delete(d.pending, toolUseID)
	if !ok {
		return false
	}
	// Identical repeated ERROR results count as poll repeats too (GD-14
	// fallout): with fail-closed sandboxing a poll can spin on the same
	// refusal forever, which is the same loop pathology. A *changing* error
	// still resets below via the hash mismatch. (isError no longer gates.)
	normOut := strings.TrimSpace(untrustedFenceRe.ReplaceAllString(output, ""))
	h := sha256.Sum256([]byte(normOut))
	respHash := hex.EncodeToString(h[:])
	if sig == d.lastSig && respHash == d.lastRespHash {
		if d.sawSleep {
			d.repeats++
			d.noSleepRepeats = 0
			d.sawSleep = false
			threshold := pollLoopRepeatThreshold
			if strings.HasPrefix(sig, "Poll:") && isExpectedWaitPollResult(normOut) {
				threshold = pollLoopWaitRepeatThreshold
			}
			if d.repeats >= threshold {
				return true
			}
		} else {
			d.noSleepRepeats++
			if d.noSleepRepeats >= pollLoopNoSleepThreshold {
				return true
			}
		}
		return false
	}
	d.lastSig = sig
	d.lastRespHash = respHash
	d.repeats = 1
	d.noSleepRepeats = 1
	d.sawSleep = false
	return false
}

func (d *pollLoopDetector) reset() {
	d.lastSig = ""
	d.lastRespHash = ""
	d.repeats = 0
	d.noSleepRepeats = 0
	d.sawSleep = false
}
