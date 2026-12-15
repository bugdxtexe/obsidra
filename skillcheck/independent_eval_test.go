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
// They cover retained post-prune skills that are NOT already targets of the
// routing-probe table, with wording a hunter would use rather than frontmatter
// keywords. The removed per-class playbooks (idor, xss, ssrf, …) are intentionally
// no longer targets: e7599cd replaced them with the methodology/router surface.
var independentTasks = []struct {
	task string
	want string
}{
	{"prove an exposed MCP server grants tools or data beyond the caller's intent", "mcp-misconfig"},
	{"the API verifies an HMAC over every request; can I replay or tamper with a signed call?", "request-signing-replay"},
	{"the UI hides the admin button, but does the backend enforce the same authorization gate?", "frontend-backend-parity"},
	{"can a workflow jump straight from draft to approved by editing its state field?", "state-machine-traversal"},
	{"both simultaneous withdrawals pass the balance check - is there a race on the ledger?", "race-conditions-methodology"},
	{"derive conservation and monotonicity invariants from the source ledger code and probe mutating endpoints", "invariant-extraction"},
	{"a vendor patched an auth check; diff pre- and post-fix builds and sweep sibling deployments for the same gap", "differential-archaeology"},
	{"find publicly readable S3, GCS and Azure buckets owned by this company", "recon-cloud-storage"},
	{"search GitHub, GitLab and pastes for leaked secrets and internal hostnames", "recon-code-leaks"},
	{"probe virtual hosts with Host and SNI variants against a baseline to find hidden vhosts", "recon-vhost-fuzzing"},
	{"check whether the login endpoint actually has rate limiting and audit logging", "negative-testing"},
	{"after a long hunt, what did we miss across coverage, identity and evidence quality?", "what-did-imiss"},
	{"quantify the business impact of this access-control bug for the report", "proof-of-impact"},
	{"draft the report for this finding using the YesWeHack description, discovery, PoC, exploitation and impact shape", "finding-report-writing"},
	{"turn this public writeup into root cause, preconditions, payload, control and the unproven boundary", "report-deconstruction"},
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

// The independent set only measures transfer to language/skills outside the
// routing-probe table; reusing a routing target would make the two tests
// depend on the same evidence and hide routing regressions.
func TestIndependentEvalTargetsStayOutsideRoutingProbes(t *testing.T) {
	routed := map[string]bool{}
	for _, probe := range routingProbes {
		routed[probe.want] = true
	}
	for _, task := range independentTasks {
		if routed[task.want] {
			t.Errorf("independent task %q reuses routing-probe target %q", task.task, task.want)
		}
	}
}
