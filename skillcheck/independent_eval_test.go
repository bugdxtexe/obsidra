package skillcheck

import (
	"fmt"
	"path/filepath"
	"testing"

	"obsidra-sdk/skill"
)

// independentTasks are written the way a hunter describes work, not by reading skill
// frontmatter. They are deliberately kept out of the routing-probe table: if the
// library only routes to description-derived phrasings, this set shows it.
//
// They cover the retained post-prune corpus (methodology, recon, prioritization,
// evidence and platform-tool skills). The removed per-class playbooks (idor, xss,
// ssrf, …) are intentionally no longer targets: e7599cd replaced them with the
// methodology/router surface, so class-specific lookup is expected to return the
// relevant methodology/evidence skill instead.
var independentTasks = []struct {
	task string
	want string
}{
	{"an old API version still answers; is it drifting from the current one?", "retired-endpoint-drift"},
	{"how do I turn a recorded request into a replayable client for fuzzing?", "traffic-to-client"},
	{"command injection is blind and the response is empty; how do I prove it fired?", "blind-evidence-and-exfil"},
	{"the CDN hides the real server; how do I find the origin IP?", "origin-ip-discovery"},
	{"drive a logged-in browser and save screenshots as evidence", "browser-session"},
	{"I need a throwaway inbox to receive a signup verification link", "obsidra-test-account"},
	{"what evidence actually proves this vulnerability class?", "class-evidence-gate"},
	{"review the authorization predicate for default-state bypasses", "authorization-semantics-review"},
	{"a proxy and backend disagree on request framing; can I poison the response queue?", "http-desync-and-cache"},
	{"bypass a voice OTP by intercepting the voicemail", "voice-otp-bypass"},
	{"turn this public writeup into a test for my target", "disclosure-to-technique"},
	{"which asset should I spend my remaining time on?", "asset-prioritization"},
	{"pull an Android APK apart and find its hidden endpoints", "mobile-app-reversing"},
	{"map the AI feature surface of this SaaS app before testing", "ai-saas"},
	{"the tool my AI agent calls has more authority than the caller", "agent-tool-abuse"},
}

// TestIndependentRoutingEval measures discovery on language the library did not author.
func TestIndependentRoutingEval(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := skill.LoadDir(filepath.Join(root, "skills"))
	if err != nil {
		t.Fatal(err)
	}
	top1, top3 := 0, 0
	var miss3, miss1 []string
	for _, task := range independentTasks {
		matches := reg.Search(task.task, "", 3)
		found := -1
		for i, m := range matches {
			if m.Name == task.want {
				found = i
				break
			}
		}
		switch {
		case found == 0:
			top1++
			top3++
		case found > 0:
			top3++
			miss1 = append(miss1, fmt.Sprintf("%q: want %s at #1, got #%d", task.task, task.want, found+1))
		default:
			names := []string{}
			for _, m := range matches {
				names = append(names, m.Name)
			}
			miss3 = append(miss3, fmt.Sprintf("%q: want %s, got %v", task.task, task.want, names))
		}
	}
	t.Logf("independent eval: top-1 %d/%d, top-3 %d/%d", top1, len(independentTasks), top3, len(independentTasks))
	for _, m := range miss1 {
		t.Logf("not first: %s", m)
	}
	for _, m := range miss3 {
		t.Logf("missed: %s", m)
	}
	// Floors are regression guards, not targets: below these the library is not
	// routing ordinary hunter language and the index needs data work, not probe edits.
	if top3*100 < len(independentTasks)*70 {
		t.Errorf("independent top-3 recall %d/%d is below the 70 percent floor", top3, len(independentTasks))
	}
	if top1*100 < len(independentTasks)*40 {
		t.Errorf("independent top-1 recall %d/%d is below the 40 percent floor", top1, len(independentTasks))
	}
}
