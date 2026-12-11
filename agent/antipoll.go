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

var (
	bashSleepRe      = regexp.MustCompile(`(?i)(?:^|[;&|\s])sleep\s+[0-9]+`)
	bashOnlySleepRe  = regexp.MustCompile(`(?i)^\s*(?:sleep\s+[0-9]+(?:\s*[;&|]+\s*)?)+\s*$`)
	bashMutateHintRe = regexp.MustCompile(`(?i)(?:^|\s)(?:-X|--request)\s*=*\s*["']?(?:POST|PUT|PATCH|DELETE)\b|(?:-d|--data|--data-raw|--data-binary|-F|--form)(?:\s|=)`)
	untrustedFenceRe = regexp.MustCompile(`(?m)^<<<(?:END_)?UNTRUSTED_OUTPUT [^\r\n]+>>>>\r?\n?`)
)

type pollLoopDetector struct {
	mu           sync.Mutex
	pending      map[string]string // toolUseID -> canonical read-only poll signature
	lastSig      string
	lastRespHash string
	sawSleep     bool
	repeats      int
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
	// Any other tool (record_fact, report_finding, ...) breaks the polling streak.
	d.reset()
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
			d.sawSleep = false
			if d.repeats >= pollLoopRepeatThreshold {
				return true
			}
		}
		return false
	}
	d.lastSig = sig
	d.lastRespHash = respHash
	d.repeats = 1
	d.sawSleep = false
	return false
}

func (d *pollLoopDetector) reset() {
	d.lastSig = ""
	d.lastRespHash = ""
	d.repeats = 0
	d.sawSleep = false
}
