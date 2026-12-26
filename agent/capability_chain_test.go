package agent

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"obsidra/db"
)

const chainPathHost = "app.example.test"

func chainTestNode(t *testing.T, id int64, kind, state string, payload map[string]any) *db.Node {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return &db.Node{ID: id, Kind: kind, State: state, Payload: raw}
}

func chainTestRef(id int64, verb, object string) CapabilityRef {
	return CapabilityRef{ID: id, Holder: "attacker", Verb: verb, Object: object}
}

func chainTestNoneClosed(string, []int64) bool { return false }

func chainTestPathKinds(path []CapabilityHop) []string {
	kinds := []string{}
	for _, hop := range path {
		kinds = append(kinds, hop.To)
	}
	return kinds
}

// The vocabulary, the hops, the schema and grant validation stay in step:
// every hop joins two known verbs and every verb leads somewhere.
func TestCapabilityChainVocabularyAndHopsConsistent(t *testing.T) {
	schema, err := json.Marshal(CapabilityGrantsSchema())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range CapabilityVocabulary() {
		if NormalizeCapabilityVerb(k.Verb) != k.Verb || k.Meaning == "" {
			t.Errorf("%q is not a word of its own vocabulary, or has no meaning", k.Verb)
		}
		if !strings.Contains(string(schema), `"`+k.Verb+`"`) {
			t.Errorf("the grants schema does not offer %q", k.Verb)
		}
		if !slices.ContainsFunc(CapabilityHopTable(), func(h CapabilityHop) bool { return h.From == k.Verb }) {
			t.Errorf("%q leads nowhere", k.Verb)
		}
	}
	seen := map[string]bool{}
	for _, h := range CapabilityHopTable() {
		if NormalizeCapabilityVerb(h.From) != h.From || NormalizeCapabilityVerb(h.To) != h.To || h.From == h.To || h.How == "" {
			t.Errorf("bad hop %+v", h)
		}
		if seen[h.From+"->"+h.To] {
			t.Errorf("hop %s to %s is listed twice", h.From, h.To)
		}
		seen[h.From+"->"+h.To] = true
	}
	for in, want := range map[string]string{" Read File ": "read_file", "act-as-admin": "act_as_admin", "retire_cert": "", "": ""} {
		if got := NormalizeCapabilityVerb(in); got != want {
			t.Errorf("NormalizeCapabilityVerb(%q) = %q, want %q", in, got, want)
		}
	}

	accepted, rejected := ValidateCapabilityGrants([]CapabilityGrant{
		{Verb: "read file", Object: "https://" + chainPathHost + "/download"},
		{Verb: "own_everything", Object: "x"},
		{Verb: "read_source", Object: " "},
	})
	if len(accepted) != 1 || accepted[0].Verb != "read_file" || accepted[0].Holder != "attacker" {
		t.Fatalf("accepted = %+v, want one normalized read_file grant with default holder", accepted)
	}
	if len(rejected) != 2 || !strings.Contains(rejected[0].Reason, "unknown verb") || !strings.Contains(rejected[1].Reason, "object") {
		t.Fatalf("rejected = %+v", rejected)
	}
	payload := CapabilityNodePayload(accepted[0], 77, "read the config", true)
	if payload["subtype"] != db.FactSubtypeCapability || payload["status"] != "held" || payload["verified"] != true ||
		payload["verb"] != "read_file" || payload["holder"] != "attacker" || !strings.Contains(payload["summary"].(string), "[verified]") {
		t.Fatalf("capability payload = %+v", payload)
	}
	if ids, ok := payload["proving_ids"].([]int64); !ok || !slices.Equal(ids, []int64{77}) {
		t.Fatalf("proving_ids = %v", payload["proving_ids"])
	}
	heldNode := chainTestNode(t, 88, db.KindFact, "confirmed", payload)
	if id, ok := FindHeldCapability([]*db.Node{heldNode}, CapabilityGrant{Verb: "READ_FILE", Object: accepted[0].Object}); !ok || id != 88 {
		t.Fatalf("FindHeldCapability = %d, %v, want 88, true", id, ok)
	}
	if _, ok := FindHeldCapability([]*db.Node{heldNode}, CapabilityGrant{Verb: "read_file", Object: "other object"}); ok {
		t.Fatal("FindHeldCapability matched a different object")
	}
}

func TestCapabilityChainPathBFS(t *testing.T) {
	admin := CapabilityRef{ID: 50, Holder: "admin", Verb: "act_as_admin", Object: "https://" + chainPathHost + "/admin"}
	closing := func(ids ...string) func(string, []int64) bool {
		return func(id string, _ []int64) bool { return slices.Contains(ids, id) }
	}
	for name, tc := range map[string]struct {
		required CapabilityRef
		held     []CapabilityRef
		closed   func(string, []int64) bool
		start    int64
		want     []string
	}{
		"two steps, first listed first": {admin, []CapabilityRef{chainTestRef(1, "read_file", chainPathHost)}, chainTestNoneClosed, 1, []string{"know_signing_key", "act_as_admin"}},
		"the shortest start wins":       {admin, []CapabilityRef{chainTestRef(1, "read_file", chainPathHost), chainTestRef(2, "know_credential", "login")}, chainTestNoneClosed, 2, []string{"act_as_admin"}},
		"another way after a dead end": {admin, []CapabilityRef{chainTestRef(1, "read_file", chainPathHost)},
			closing("capability_path#50:read_file-to-know_signing_key"), 1, []string{"know_credential", "act_as_admin"}},
		"every way closed": {admin, []CapabilityRef{chainTestRef(1, "read_file", chainPathHost)},
			closing("capability_path#50:read_file-to-know_signing_key", "capability_path#50:read_file-to-know_credential", "capability_path#50:read_file-to-read_source"), 0, []string{}},
		"a gained step shortens it": {admin, []CapabilityRef{chainTestRef(1, "read_file", chainPathHost), chainTestRef(9, "know_signing_key", chainPathHost)}, chainTestNoneClosed, 9, []string{"act_as_admin"}},
		"already held":              {admin, []CapabilityRef{chainTestRef(1, "act_as_admin", chainPathHost), chainTestRef(2, "read_file", chainPathHost)}, chainTestNoneClosed, 0, []string{}},
		"unknown required verb":     {chainTestRef(50, "retire_cert", "edge"), []CapabilityRef{chainTestRef(1, "read_file", chainPathHost)}, chainTestNoneClosed, 0, []string{}},
		"unknown held verb":         {admin, []CapabilityRef{chainTestRef(1, "list_images", chainPathHost)}, chainTestNoneClosed, 0, []string{}},
		"nothing held":              {admin, nil, chainTestNoneClosed, 0, []string{}},
		"file read on another host": {admin, []CapabilityRef{chainTestRef(1, "read_file", "https://other.example.test/f")}, chainTestNoneClosed, 0, []string{}},
		"login found on another":    {admin, []CapabilityRef{chainTestRef(1, "know_credential", "https://other.example.test/f")}, chainTestNoneClosed, 1, []string{"act_as_admin"}},
		"the newest of one kind":    {admin, []CapabilityRef{chainTestRef(3, "know_credential", "old"), chainTestRef(4, "know_credential", "new")}, chainTestNoneClosed, 4, []string{"act_as_admin"}},
	} {
		start, path := CapabilityPath(tc.required, tc.held, tc.closed)
		if got := chainTestPathKinds(path); !slices.Equal(got, tc.want) || start.ID != tc.start {
			t.Errorf("%s: start %d path %v, want start %d path %v", name, start.ID, got, tc.start, tc.want)
		}
	}
	// No path is longer than the limit, from anywhere to anywhere.
	for _, from := range CapabilityVocabulary() {
		for _, to := range CapabilityVocabulary() {
			if _, path := CapabilityPath(chainTestRef(50, to.Verb, ""), []CapabilityRef{chainTestRef(1, from.Verb, "")}, chainTestNoneClosed); len(path) > maxCapabilityPathHops {
				t.Errorf("%s to %s takes %d hops", from.Verb, to.Verb, len(path))
			}
		}
	}

	// Scoped paths only start from what is held on another host and must cross
	// the scope boundary through a scoped hop.
	scopedStart, scopedPath := ScopedCapabilityPath(admin, []CapabilityRef{chainTestRef(7, "reach_scoped_service", "https://other.example.test/api")}, chainTestNoneClosed)
	if want := []string{"access_scoped_service", "act_as_admin"}; scopedStart.ID != 7 || !slices.Equal(chainTestPathKinds(scopedPath), want) {
		t.Fatalf("scoped path start=%d kinds=%v, want start 7 kinds %v", scopedStart.ID, chainTestPathKinds(scopedPath), want)
	}
	browserRequired := chainTestRef(51, "run_script_in_browser", "https://"+chainPathHost+"/page")
	if _, path := ScopedCapabilityPath(browserRequired, []CapabilityRef{chainTestRef(8, "run_script_in_browser", "https://other.example.test/f")}, chainTestNoneClosed); len(path) != 0 {
		t.Fatalf("a browser script held on another host must not reach the target host's browser: %v", chainTestPathKinds(path))
	}
}

func TestCapabilityChainPathChainAndBridge(t *testing.T) {
	required := CapabilityRef{ID: 30, Holder: "admin", Verb: "act_as_admin", Object: "admin panel on " + chainPathHost}
	start := CapabilityRef{ID: 20, Holder: "attacker", Verb: "read_file", Object: "https://" + chainPathHost + "/download", ProvingIDs: []int64{10}}
	_, path := CapabilityPath(required, []CapabilityRef{start}, chainTestNoneClosed)
	c := CapabilityPathChain(required, start, path)
	if c.ID != "capability_path#30:read_file-to-know_signing_key" || c.RuleID != chainRuleCapabilityPath || c.Priority != 96 || c.Host != chainPathHost {
		t.Fatalf("chain = %+v", c)
	}
	if want := []string{"read_file", "know_signing_key", "act_as_admin"}; !slices.Equal(c.Path, want) || !slices.Equal(c.EvidenceNodeIDs, []int64{20, 30}) {
		t.Fatalf("chain = %+v, want path %v with evidence 20 and 30", c, want)
	}
	if !strings.Contains(c.NextAction, "step 1 of 2") || !strings.Contains(c.NextAction, "expected grant: know_signing_key") {
		t.Errorf("next action = %q", c.NextAction)
	}
	if !slices.Equal(c.Preconditions, []string{"held_verified(attacker:read_file:https://" + chainPathHost + "/download)", "required(admin:act_as_admin:admin panel on " + chainPathHost + ")"}) {
		t.Errorf("preconditions = %v", c.Preconditions)
	}

	held := []CapabilityRef{
		chainTestRef(1, "read_file", "https://"+chainPathHost+"/a"),
		chainTestRef(2, "read_file", "https://"+chainPathHost+"/b"),
		chainTestRef(3, "read_file", "https://"+chainPathHost+"/c"),
		chainTestRef(4, "read_file", "https://"+chainPathHost+"/d"),
	}
	bridge := CapabilityBridgeCandidates(required, held)
	if len(bridge) != maxBridgeHeld {
		t.Fatalf("bridge candidates = %d, want %d", len(bridge), maxBridgeHeld)
	}
	if !slices.ContainsFunc(bridge, func(r CapabilityRef) bool { return r.ID == 4 }) {
		t.Fatalf("bridge candidates %v must always include the newest held capability", bridge)
	}
	bc, ok := CapabilityBridgeChain(required, held)
	if !ok || bc.ID != "capability_bridge#30" || bc.RuleID != "capability_bridge" || bc.Priority != 95 || bc.Host != chainPathHost {
		t.Fatalf("bridge chain = %+v, ok=%v", bc, ok)
	}
	if _, ok := CapabilityBridgeChain(required, nil); ok {
		t.Fatal("no held capability must yield no bridge")
	}
}

func TestFindingChainPowersAndPairs(t *testing.T) {
	for _, p := range FindingPowers() {
		for _, verb := range p.Verbs {
			if NormalizeCapabilityVerb(verb) != verb {
				t.Errorf("finding power %s uses unknown verb %q", p.Class, verb)
			}
		}
		if p.Clue && p.Action == "" {
			t.Errorf("clue %s has no action", p.Class)
		}
	}
	for _, pair := range FindingPairs() {
		if FindingPowerByClass(pair.A[0]) == nil || FindingPowerByClass(pair.B[0]) == nil {
			t.Errorf("pair %s names an unknown class: %v / %v", pair.Rule, pair.A, pair.B)
		}
		if pair.To != "" && NormalizeCapabilityVerb(pair.To) == "" {
			t.Errorf("pair %s aims at unknown verb %q", pair.Rule, pair.To)
		}
	}

	for _, tc := range []struct {
		vc, summary, want string
	}{
		{"xss", "reflected XSS in search", "xss"},
		{"information-disclosure", "Exposed .git repository on the host", "exposed_source"},
		{"secret-exposure", "JWT signing key exposed in the JS bundle", "secret-exposure"},
		{"jwt-weakness", "JWT alg none accepted by the API", "jwt-weakness"},
		{"ssti", "SSTI in the invoice template", "ssti"},
		{"other", "Template injection on /render", "ssti"},
		{"xss", "Server-side XSS in the headless Chrome PDF renderer", headlessRenderClass},
		{"info-disclosure", "Verbose error page leaks a stack trace", disclosureClass},
		{"idor", "Cross-tenant read of an invoice", "idor"},
		{"file-upload", "Unrestricted upload of a PHP file", "file-upload"},
	} {
		got := ""
		if p := FindingPowerOf(tc.vc, tc.summary); p != nil {
			got = p.Class
		}
		if got != tc.want {
			t.Errorf("FindingPowerOf(%q, %q) = %q, want %q", tc.vc, tc.summary, got, tc.want)
		}
	}
	if p := FindingPowerOf("other", "no template injection found after testing the search parameter"); p != nil {
		t.Fatalf("a negative summary must not be read as an SSTI finding: %+v", p)
	}

	// ClassedFindings ignores pending and dismissed findings; ClassedCluesFromFacts
	// reads only verified clue facts.
	findings := []*db.Node{
		chainTestNode(t, 10, db.KindFinding, "confirmed", map[string]any{"vulnclass": "ssti", "name": "SSTI", "summary": "SSTI on https://" + chainPathHost + "/render", "status": "confirmed"}),
		chainTestNode(t, 11, db.KindFinding, "confirmed", map[string]any{"vulnclass": "ssti", "summary": "SSTI on https://" + chainPathHost + "/other", "status": "pending"}),
		chainTestNode(t, 12, db.KindFinding, "confirmed", map[string]any{"vulnclass": "ssti", "summary": "SSTI on https://" + chainPathHost + "/third", "status": "false_positive"}),
	}
	classed := ClassedFindings(findings)
	if len(classed) != 1 || classed[0].ID != 10 || classed[0].Host != chainPathHost || classed[0].Power.Class != "ssti" {
		t.Fatalf("classed findings = %+v, want only confirmed finding 10", classed)
	}
	// The authoritative triage status lives on the findings row, not the node
	// payload: a pending status supplied by the caller must suppress the lead.
	if got := ClassedFindingsWithStatus(findings, map[int64]string{10: "pending"}); len(got) != 0 {
		t.Fatalf("pending status override still produced leads: %+v", got)
	}
	facts := []*db.Node{
		chainTestNode(t, 20, db.KindFact, "confirmed", map[string]any{"summary": "JWT signing key exposed at https://" + chainPathHost + "/app.js", "confidence": "verified"}),
		chainTestNode(t, 21, db.KindFact, "confirmed", map[string]any{"summary": "JWT signing key exposed at https://" + chainPathHost + "/app.js", "confidence": "inferred"}),
	}
	clues := ClassedCluesFromFacts(facts)
	if len(clues) != 1 || clues[0].ID != 20 || clues[0].Power.Class != "secret-exposure" {
		t.Fatalf("clues = %+v, want only verified clue fact 20", clues)
	}

	// One lead per class and host; multiple confirmed findings of the class are
	// evidence on the same lead.
	sstiLeads := FindingLeads(append(classed, ClassedFinding{ID: 13, Host: chainPathHost, Power: FindingPowerByClass("ssti")}), nil, nil)
	if len(sstiLeads) != 1 || sstiLeads[0].ID != "ssti_to_execute_command@"+chainPathHost || sstiLeads[0].Priority != 89 || !sstiLeads[0].Assumed {
		t.Fatalf("ssti leads = %+v", sstiLeads)
	}
	if !slices.Equal(sstiLeads[0].EvidenceNodeIDs, []int64{10, 13}) || !strings.Contains(sstiLeads[0].NextAction, "expected grant: execute_command") {
		t.Fatalf("ssti lead = %+v", sstiLeads[0])
	}

	// Pairs need both sides on the same host; hostless findings never pair.
	pairNodes := []ClassedFinding{
		{ID: 30, Host: chainPathHost, Power: FindingPowerByClass("path-traversal")},
		{ID: 31, Host: chainPathHost, Power: FindingPowerByClass("file-upload")},
		{ID: 32, Host: chainPathHost, Power: FindingPowerByClass("xss")},
		{ID: 33, Host: chainPathHost, Power: FindingPowerByClass("csrf")},
		{ID: 34, Host: "", Power: FindingPowerByClass("ssrf")},
		{ID: 35, Host: "", Power: FindingPowerByClass("open-redirect")},
	}
	pairs := PairLeads(pairNodes, nil)
	byRule := map[string]UnlockedChain{}
	for _, c := range pairs {
		byRule[c.RuleID] = c
	}
	execPair, ok := byRule["file_read_upload_to_exec"]
	if !ok || !execPair.Pair || execPair.ID != "file_read_upload_to_exec@"+chainPathHost || execPair.Priority != 93 || !slices.Equal(execPair.EvidenceNodeIDs, []int64{30, 31}) {
		t.Fatalf("exec pair = %+v, ok=%v", execPair, ok)
	}
	if !strings.Contains(execPair.NextAction, "expected grant: execute_command") {
		t.Errorf("pair action = %q", execPair.NextAction)
	}
	if csrfPair, ok := byRule["xss_csrf_to_privileged_action"]; !ok || !slices.Equal(csrfPair.EvidenceNodeIDs, []int64{32, 33}) {
		t.Fatalf("csrf pair = %+v, ok=%v", csrfPair, ok)
	}
	if _, ok := byRule["redirect_ssrf_to_internal"]; ok {
		t.Fatal("hostless findings must not pair")
	}

	// Projected capabilities skip what the finding already gives and what is
	// already granted; the projected path is assumed, not held.
	projected := ProjectedCapabilities([]ClassedFinding{{ID: 10, Host: chainPathHost, Power: FindingPowerByClass("ssti")}}, "read_file", nil)
	if len(projected) != 1 || projected[0].Verb != "execute_command" || projected[0].ID != 10 || projected[0].HostName() != chainPathHost {
		t.Fatalf("projected = %+v", projected)
	}
	if got := ProjectedCapabilities([]ClassedFinding{{ID: 10, Host: chainPathHost, Power: FindingPowerByClass("ssti")}}, "execute_command", nil); len(got) != 0 {
		t.Fatalf("a finding that gives the wanted verb needs no path: %+v", got)
	}
	reqRead := CapabilityRef{ID: 40, Holder: "attacker", Verb: "read_file", Object: "config on " + chainPathHost}
	from, pth := CapabilityPath(reqRead, projected, chainTestNoneClosed)
	if from.ID != 10 || !slices.Equal(chainTestPathKinds(pth), []string{"read_file"}) {
		t.Fatalf("projected path from=%d kinds=%v", from.ID, chainTestPathKinds(pth))
	}
	pc := ProjectedPathChain(reqRead, classed[0], pth)
	if pc.Priority != 94 || !pc.Assumed || pc.Preconditions[0] != "vuln_confirmed(ssti, "+chainPathHost+")" || !strings.Contains(pc.NextAction, "usually gives execute_command") {
		t.Fatalf("projected chain = %+v", pc)
	}
}

func TestFindingChainNegativeClosure(t *testing.T) {
	const chainID = "capability_path#50:read_file-to-know_signing_key"
	negFact := chainTestNode(t, 30, db.KindFact, "confirmed", map[string]any{"summary": "no signing key readable in the config", "confidence": "observed"})
	heldCap := chainTestNode(t, 31, db.KindFact, "confirmed", map[string]any{
		"subtype": db.FactSubtypeCapability, "status": "held", "verified": true,
		"holder": "attacker", "verb": "know_signing_key", "object": "secret in config",
	})
	chain := UnlockedChain{ID: chainID, EvidenceNodeIDs: []int64{20, 50}}
	intent := chainTestNode(t, 60, db.KindIntent, "done", map[string]any{"summary": "Try reading the signing key on " + chainPathHost + " [" + chainID + "]"})

	// A negative fact alone closes the hop.
	history := ChainHistory{Intents: []*db.Node{intent}, YieldsOf: map[int64][]int64{60: {30}}}
	if !history.ClosedNegative(chain, []*db.Node{negFact}, nil) {
		t.Fatal("a finished intent that yielded only a negative fact must close the hop")
	}
	// An intent that gained a verified capability did not end negative.
	history.YieldsOf[60] = []int64{30, 31}
	if history.ClosedNegative(chain, []*db.Node{negFact, heldCap}, nil) {
		t.Fatal("a verified held capability gained by the intent must keep the hop open")
	}
	// An unverified capability grant is not progress.
	unverified := chainTestNode(t, 32, db.KindFact, "confirmed", map[string]any{
		"subtype": db.FactSubtypeCapability, "status": "held", "verified": false,
		"holder": "attacker", "verb": "know_signing_key", "object": "guessed secret",
	})
	if !history.ClosedNegative(chain, []*db.Node{negFact, unverified}, nil) {
		t.Fatal("an unverified capability grant must not keep a negative hop open")
	}
	// A positive fact is progress.
	posFact := chainTestNode(t, 33, db.KindFact, "confirmed", map[string]any{"summary": "no auth required on the admin endpoint", "confidence": "observed"})
	history.YieldsOf[60] = []int64{30, 33}
	if history.ClosedNegative(chain, []*db.Node{negFact, posFact}, nil) {
		t.Fatal("a positive fact must keep the hop open")
	}
	// A non-dismissed finding is progress; a dismissed one is not.
	confirmedFinding := chainTestNode(t, 34, db.KindFinding, "confirmed", map[string]any{"status": "confirmed", "summary": "found"})
	falsePositive := chainTestNode(t, 35, db.KindFinding, "confirmed", map[string]any{"status": "false_positive", "summary": "not a bug"})
	history.YieldsOf[60] = []int64{30, 34}
	if history.ClosedNegative(chain, []*db.Node{negFact}, []*db.Node{confirmedFinding}) {
		t.Fatal("a confirmed finding yielded by the intent must keep the hop open")
	}
	history.YieldsOf[60] = []int64{30, 35}
	if !history.ClosedNegative(chain, []*db.Node{negFact}, []*db.Node{falsePositive}) {
		t.Fatal("a dismissed finding must not keep a negative hop open")
	}
	// Target-planted text never closes a hop.
	history.YieldsOf[60] = []int64{30}
	untrusted := chainTestNode(t, 36, db.KindFact, "confirmed", map[string]any{"summary": "no signing key readable", "outcome": "negative", "source": factSourceTargetResponse})
	if history.ClosedNegative(chain, []*db.Node{untrusted}, nil) {
		t.Fatal("a target_response negative must not close a hop")
	}
	// A negative that names untested dimensions leaves work to do.
	untested := chainTestNode(t, 37, db.KindFact, "confirmed", map[string]any{
		"summary": "no signing key readable", "outcome": "negative",
		"observation_scope": map[string]any{"host": chainPathHost, "untested_dimensions": []any{"backup files"}},
	})
	if history.ClosedNegative(chain, []*db.Node{untested}, nil) {
		t.Fatal("a negative naming untested dimensions must keep the hop open")
	}
	// An inferred negative means the means were not exhausted; it must not
	// close a hop.
	inferredNeg := chainTestNode(t, 38, db.KindFact, "confirmed", map[string]any{"summary": "no signing key readable", "confidence": "inferred"})
	history.YieldsOf[60] = []int64{38}
	if history.ClosedNegative(chain, []*db.Node{inferredNeg}, nil) {
		t.Fatal("an inferred negative must not close a hop")
	}
	history.YieldsOf[60] = []int64{30}
	// Evidence newer than the intent reopens the chain.
	newer := chain
	newer.EvidenceNodeIDs = []int64{20, 99}
	if history.ClosedNegative(newer, []*db.Node{negFact}, nil) {
		t.Fatal("evidence newer than the finished intent must reopen the chain")
	}
	// Steered intents start from the steer mark.
	negAfter := chainTestNode(t, 36, db.KindFact, "confirmed", map[string]any{"summary": "no signing key readable in the config"})
	steered := chainTestNode(t, 40, db.KindIntent, "done", map[string]any{
		"summary": "follow the hop", "steered_chains": []map[string]any{{"id": chainID, "after": 35}},
	})
	sh := ChainHistory{Intents: []*db.Node{steered}, YieldsOf: map[int64][]int64{40: {36}}}
	if sh.ClosedNegative(UnlockedChain{ID: chainID, EvidenceNodeIDs: []int64{20, 37}}, []*db.Node{negAfter}, nil) {
		t.Fatal("evidence newer than the steer mark must reopen the chain")
	}
	if !sh.ClosedNegative(UnlockedChain{ID: chainID, EvidenceNodeIDs: []int64{20, 36}}, []*db.Node{negAfter}, nil) {
		t.Fatal("a steered intent that yielded only a negative after the steer mark must close the hop")
	}

	// Chain IDs are matched as whole tokens.
	if IntentNamesChain(intent, "capability_path#50:read_file-to-know_signing_key") != true {
		t.Fatal("intent summary must name the chain")
	}
	longer := chainTestNode(t, 41, db.KindIntent, "open", map[string]any{"summary": "work on capability_path#50:read_file-to-know_signing_key_extra"})
	if IntentNamesChain(longer, chainID) {
		t.Fatal("a chain ID must not match inside a longer identifier")
	}
	hostChain := UnlockedChain{ID: "ssti_to_execute_command@" + chainPathHost}
	hostIntent := chainTestNode(t, 42, db.KindIntent, "open", map[string]any{"summary": "do it on ssti_to_execute_command@" + chainPathHost + ".evil"})
	if IntentNamesChain(hostIntent, hostChain.ID) {
		t.Fatal("a chain ID must not match inside a longer host name")
	}
	if !ChainSuppressed(hostChain, []*db.Node{chainTestNode(t, 43, db.KindIntent, "running", map[string]any{"summary": "run [" + hostChain.ID + "]"})}, nil, nil, ChainHistory{}) {
		t.Fatal("an open intent carrying the chain must suppress it")
	}

	// IntentSeeksCapability: summary words or a declared gain.
	readReq := CapabilityRef{ID: 60, Holder: "attacker", Verb: "read_file", Object: "config file on " + chainPathHost}
	seeking := chainTestNode(t, 44, db.KindIntent, "running", map[string]any{"summary": "read file from config file on " + chainPathHost})
	if !IntentSeeksCapability(seeking, readReq, chainPathHost) {
		t.Fatal("an intent summary naming the verb and object must seek the capability")
	}
	gaining := chainTestNode(t, 45, db.KindIntent, "running", map[string]any{"summary": "get it", "gains": []map[string]any{{"verb": "read_file", "object": "config file on " + chainPathHost}}})
	if !IntentSeeksCapability(gaining, readReq, chainPathHost) {
		t.Fatal("an intent gain naming the capability must seek it")
	}
	if IntentSeeksCapability(seeking, readReq, "other.example.test") {
		t.Fatal("an intent naming another host must not seek the capability")
	}
}

func chainSweepRoute(host, method, route string, params, tested []string) SweepRoute {
	return SweepRoute{Host: host, Route: route, Method: method, Params: params, Path: openSweepSegments(route), TestedClasses: tested}
}

func TestVariantSweepSiblingRanking(t *testing.T) {
	// Canonical surface: routes and inputs become the sweep view.
	routes := []db.CanonicalRoute{
		{ID: 1, Authority: chainPathHost + ":443", Method: "GET", PathTemplate: "/api/v1/users/{id}"},
		{ID: 2, Authority: chainPathHost, Method: "GET", PathTemplate: "/api/v1/users/{id}/export"},
		{ID: 3, Authority: chainPathHost, Method: "POST", PathTemplate: "/api/v1/users/{id}/settings"},
		{ID: 4, Authority: chainPathHost, Method: "GET", PathTemplate: "/api/v1/orders/{id}"},
		{ID: 5, Authority: chainPathHost, Method: "GET", PathTemplate: "/api/v1/health"},
		{ID: 6, Authority: chainPathHost, Method: "GET", PathTemplate: "/static/app.js"},
		{ID: 7, Authority: "other.example.test", Method: "GET", PathTemplate: "/api/v1/users/{id}/export"},
	}
	inputs := []db.CanonicalInput{
		{RouteID: 1, Location: "query", ParamName: "include"},
		{RouteID: 2, Location: "query", ParamName: "include"},
		{RouteID: 3, Location: "query", ParamName: "include"},
		{RouteID: 4, Location: "query", ParamName: "include"},
	}
	sweepRoutes := SweepRoutesFromCanonical(routes, inputs)
	if len(sweepRoutes) != 6 {
		t.Fatalf("sweep routes = %d, want 6 (static app.js filtered, other host kept)", len(sweepRoutes))
	}
	for _, r := range sweepRoutes {
		if r.RouteID == 1 && (r.Host != chainPathHost || len(r.Params) != 1 || r.Params[0] != "include") {
			t.Fatalf("route 1 = %+v", r)
		}
	}

	finding := chainTestNode(t, 10, db.KindFinding, "confirmed", map[string]any{
		"vulnclass": "idor", "name": "IDOR on user export",
		"summary": "Cross-tenant read of another user's export: GET https://" + chainPathHost + "/api/v1/users/42?include=profile",
		"status":  "confirmed",
	})
	sf, ok := SweptFindingOf(finding)
	if !ok || sf.Host != chainPathHost || sf.Class != "idor" || !slices.Equal(sf.Routes, []string{"/api/v1/users/{id}"}) || !slices.Equal(sf.Params, []string{"include"}) {
		t.Fatalf("swept finding = %+v, ok=%v", sf, ok)
	}
	names, tested := SweepSiblings(sweepRoutes, nil, []SweptFinding{sf})
	want := []string{
		"GET /api/v1/users/{id}/export",
		"POST /api/v1/users/{id}/settings",
		"GET /api/v1/orders/{id}",
		"GET /api/v1/health",
	}
	if !slices.Equal(names, want) || tested {
		t.Fatalf("siblings = %v tested=%v, want %v tested=false", names, tested, want)
	}

	// Mark the closest sibling tested for the class: it is reported as tested
	// and dropped from the untested list.
	for i := range sweepRoutes {
		if sweepRoutes[i].RouteID == 2 {
			sweepRoutes[i].TestedClasses = []string{"idor"}
		}
	}
	names, tested = SweepSiblings(sweepRoutes, nil, []SweptFinding{sf})
	if !tested || slices.Contains(names, "GET /api/v1/users/{id}/export") || len(names) != 3 {
		t.Fatalf("after testing export: siblings=%v tested=%v", names, tested)
	}

	// A structured negative fact also marks a route tested.
	fact := chainTestNode(t, 20, db.KindFact, "confirmed", map[string]any{
		"summary": "IDOR not reproducible on the settings route", "outcome": "negative",
		"observation_scope": map[string]any{"host": chainPathHost, "path": "/api/v1/users/43/settings"},
	})
	names, tested = SweepSiblings(sweepRoutes, []*db.Node{fact}, []SweptFinding{sf})
	if !tested || slices.Contains(names, "POST /api/v1/users/{id}/settings") {
		t.Fatalf("negative fact did not mark settings tested: siblings=%v tested=%v", names, tested)
	}

	// When every sibling the task knows was tested, nothing is left.
	for i := range sweepRoutes {
		if sweepRoutes[i].Host == chainPathHost {
			sweepRoutes[i].TestedClasses = []string{"idor"}
		}
	}
	names, tested = SweepSiblings(sweepRoutes, nil, []SweptFinding{sf})
	if len(names) != 0 || !tested {
		t.Fatalf("all siblings tested: names=%v tested=%v", names, tested)
	}
}

func TestVariantSweepGeneratorRespectsConfirmedOpenAndHistory(t *testing.T) {
	findings := []*db.Node{
		chainTestNode(t, 10, db.KindFinding, "confirmed", map[string]any{
			"vulnclass": "idor", "summary": "IDOR on https://" + chainPathHost + "/api/v1/users/42?include=profile", "status": "confirmed",
		}),
		chainTestNode(t, 11, db.KindFinding, "confirmed", map[string]any{
			"vulnclass": "idor", "summary": "IDOR on https://" + chainPathHost + "/api/v1/users/43", "status": "pending",
		}),
		chainTestNode(t, 12, db.KindFinding, "confirmed", map[string]any{
			"vulnclass": "secret-exposure", "summary": "JWT signing key exposed at https://" + chainPathHost + "/app.js", "status": "confirmed",
		}),
		chainTestNode(t, 13, db.KindFinding, "confirmed", map[string]any{
			"vulnclass": "xss", "summary": "Reflected XSS on https://other.example.test/search?q=", "status": "confirmed",
		}),
	}
	routes := []SweepRoute{
		chainSweepRoute(chainPathHost, "GET", "/api/v1/users/{id}/export", []string{"include"}, nil),
		chainSweepRoute(chainPathHost, "POST", "/api/v1/users/{id}/settings", []string{"include"}, nil),
		chainSweepRoute("other.example.test", "GET", "/search/{id}", []string{"q"}, nil),
	}
	in := VariantSweepInput{Findings: findings, Routes: routes, Room: 5}
	leads := GenerateVariantSweeps(in)
	if len(leads) != 2 {
		t.Fatalf("sweeps = %+v, want idor and xss sweeps only", leads)
	}
	byID := map[string]UnlockedChain{}
	for _, c := range leads {
		byID[c.ID] = c
	}
	idorSweep, ok := byID["variant_sweep_idor@"+chainPathHost]
	if !ok || idorSweep.RuleID != "variant_sweep_idor" || idorSweep.Priority != 40 || !idorSweep.Assumed {
		t.Fatalf("idor sweep = %+v, ok=%v", idorSweep, ok)
	}
	if !slices.Equal(idorSweep.EvidenceNodeIDs, []int64{10}) || !slices.Equal(idorSweep.Preconditions, []string{"vuln_confirmed(idor, " + chainPathHost + ")"}) {
		t.Fatalf("idor sweep evidence/preconditions = %+v", idorSweep)
	}
	if !strings.Contains(idorSweep.NextAction, "GET /api/v1/users/{id}/export") || !strings.Contains(idorSweep.NextAction, "POST /api/v1/users/{id}/settings") {
		t.Fatalf("idor sweep action = %q", idorSweep.NextAction)
	}
	if _, ok := byID["variant_sweep_xss@other.example.test"]; !ok {
		t.Fatalf("missing xss sweep: %+v", leads)
	}
	// An authoritative pending status suppresses the sweep even when the node
	// payload has no status field.
	if got := GenerateVariantSweeps(VariantSweepInput{Findings: findings, Routes: routes, FindingStatus: map[int64]string{10: "pending"}, Room: 5}); len(got) != 1 || got[0].ID != "variant_sweep_xss@other.example.test" {
		t.Fatalf("pending status override: %+v", got)
	}

	// An open intent already carrying the sweep suppresses it.
	open := []*db.Node{chainTestNode(t, 20, db.KindIntent, "running", map[string]any{"summary": "sweep variants [variant_sweep_idor@" + chainPathHost + "]"})}
	if got := GenerateVariantSweeps(VariantSweepInput{Findings: findings, Routes: routes, OpenIntents: open, Room: 5}); len(got) != 1 || got[0].ID != "variant_sweep_xss@other.example.test" {
		t.Fatalf("with open sweep intent: %+v", got)
	}

	// A finished intent that took the sweep on suppresses it; a finding newer
	// than that intent reopens it.
	doneIntent := chainTestNode(t, 20, db.KindIntent, "done", map[string]any{"summary": "sweep [variant_sweep_idor@" + chainPathHost + "]"})
	history := ChainHistory{Intents: []*db.Node{doneIntent}, YieldsOf: map[int64][]int64{20: {}}}
	if got := GenerateVariantSweeps(VariantSweepInput{Findings: findings, Routes: routes, History: history, Room: 5}); len(got) != 1 || got[0].ID != "variant_sweep_xss@other.example.test" {
		t.Fatalf("with finished sweep intent: %+v", got)
	}
	newerFinding := chainTestNode(t, 30, db.KindFinding, "confirmed", map[string]any{
		"vulnclass": "idor", "summary": "IDOR on https://" + chainPathHost + "/api/v1/users/44?include=profile", "status": "confirmed",
	})
	if got := GenerateVariantSweeps(VariantSweepInput{Findings: append([]*db.Node{newerFinding}, findings...), Routes: routes, History: history, Room: 5}); len(got) != 2 || got[0].ID != "variant_sweep_idor@"+chainPathHost || !slices.Equal(got[0].EvidenceNodeIDs, []int64{30, 10}) {
		t.Fatalf("with a newer finding after the sweep: %+v", got)
	}

	// Every sibling tested => no sweep.
	testedRoutes := []SweepRoute{
		chainSweepRoute(chainPathHost, "GET", "/api/v1/users/{id}/export", []string{"include"}, []string{"idor"}),
		chainSweepRoute(chainPathHost, "POST", "/api/v1/users/{id}/settings", []string{"include"}, []string{"idor"}),
		chainSweepRoute("other.example.test", "GET", "/search/{id}", []string{"q"}, []string{"xss"}),
	}
	if got := GenerateVariantSweeps(VariantSweepInput{Findings: findings, Routes: testedRoutes, Room: 5}); len(got) != 0 {
		t.Fatalf("all siblings tested should emit nothing: %+v", got)
	}

	// Room is honoured and the generator caps at three sweeps.
	more := append([]*db.Node{}, findings...)
	for i := 0; i < 5; i++ {
		host := []string{"h1.example.test", "h2.example.test", "h3.example.test", "h4.example.test", "h5.example.test"}[i]
		more = append(more, chainTestNode(t, int64(50+i), db.KindFinding, "confirmed", map[string]any{
			"vulnclass": "idor", "summary": "IDOR on https://" + host + "/api/users/1", "status": "confirmed",
		}))
	}
	if got := GenerateVariantSweeps(VariantSweepInput{Findings: more, Room: 5}); len(got) != maxVariantSweeps {
		t.Fatalf("sweeps = %d, want cap %d", len(got), maxVariantSweeps)
	}
	if got := GenerateVariantSweeps(VariantSweepInput{Findings: more, Room: 1}); len(got) != 1 {
		t.Fatalf("sweeps with room 1 = %d", len(got))
	}
}

func TestCapabilityChainSynthesizeTypedChains(t *testing.T) {
	facts := []*db.Node{
		chainTestNode(t, 20, db.KindFact, "confirmed", map[string]any{
			"subtype": db.FactSubtypeCapability, "status": "held", "verified": true,
			"holder": "attacker", "verb": "read_file", "object": "https://" + chainPathHost + "/download", "proving_ids": []int64{10},
		}),
		chainTestNode(t, 30, db.KindFact, "confirmed", map[string]any{
			"subtype": db.FactSubtypeCapability, "status": "required",
			"holder": "admin", "verb": "act_as_admin", "object": "admin panel on " + chainPathHost,
		}),
	}
	findings := []*db.Node{
		chainTestNode(t, 10, db.KindFinding, "confirmed", map[string]any{"vulnclass": "lfi", "summary": "File read on https://" + chainPathHost + "/download", "status": "confirmed"}),
		chainTestNode(t, 11, db.KindFinding, "confirmed", map[string]any{"vulnclass": "ssti", "summary": "SSTI on https://" + chainPathHost + "/render", "status": "confirmed"}),
		chainTestNode(t, 12, db.KindFinding, "confirmed", map[string]any{"vulnclass": "xss", "summary": "XSS on https://" + chainPathHost + "/search", "status": "confirmed"}),
		chainTestNode(t, 13, db.KindFinding, "confirmed", map[string]any{"vulnclass": "csrf", "summary": "CSRF on https://" + chainPathHost + "/settings", "status": "confirmed"}),
		chainTestNode(t, 14, db.KindFinding, "confirmed", map[string]any{"vulnclass": "path-traversal", "summary": "LFI on https://" + chainPathHost + "/files", "status": "confirmed"}),
		chainTestNode(t, 15, db.KindFinding, "confirmed", map[string]any{"vulnclass": "file-upload", "summary": "Upload on https://" + chainPathHost + "/upload", "status": "confirmed"}),
	}
	leads := SynthesizeTypedChains(TypedChainInput{Facts: facts, Findings: findings})
	byID := map[string]UnlockedChain{}
	for _, c := range leads {
		byID[c.ID] = c
	}
	path, ok := byID["capability_path#30:read_file-to-know_signing_key"]
	if !ok {
		t.Fatalf("missing capability path; leads = %v", chainTestIDs(leads))
	}
	if want := []string{"read_file", "know_signing_key", "act_as_admin"}; !slices.Equal(path.Path, want) || path.Priority != 96 || path.Host != chainPathHost {
		t.Fatalf("capability path = %+v, want path %v", path, want)
	}
	if _, ok := byID["capability_bridge#30"]; !ok {
		t.Fatalf("missing capability bridge; leads = %v", chainTestIDs(leads))
	}
	if _, ok := byID["ssti_to_execute_command@"+chainPathHost]; !ok {
		t.Fatalf("missing ssti finding lead; leads = %v", chainTestIDs(leads))
	}
	for _, id := range []string{"xss_csrf_to_privileged_action@" + chainPathHost, "file_read_upload_to_exec@" + chainPathHost} {
		if _, ok := byID[id]; !ok {
			t.Fatalf("missing pair %s; leads = %v", id, chainTestIDs(leads))
		}
	}
	if leads[0].Priority != 96 || leads[0].RuleID != chainRuleCapabilityPath {
		t.Fatalf("highest priority lead = %+v, want capability path first", leads[0])
	}

	// A finished negative intent closes the first hop: the search takes the
	// next way instead of offering the dead hop again.
	negFact := chainTestNode(t, 41, db.KindFact, "confirmed", map[string]any{"summary": "no signing key readable in the config", "confidence": "observed"})
	history := ChainHistory{
		Intents:  []*db.Node{chainTestNode(t, 40, db.KindIntent, "done", map[string]any{"summary": "try the hop [capability_path#30:read_file-to-know_signing_key]"})},
		YieldsOf: map[int64][]int64{40: {41}},
	}
	leads = SynthesizeTypedChains(TypedChainInput{Facts: append(append([]*db.Node{}, facts...), negFact), Findings: findings, History: history})
	if slices.ContainsFunc(leads, func(c UnlockedChain) bool { return c.ID == "capability_path#30:read_file-to-know_signing_key" }) {
		t.Fatalf("closed negative hop is still offered: %v", chainTestIDs(leads))
	}
	if !slices.ContainsFunc(leads, func(c UnlockedChain) bool { return c.ID == "capability_path#30:read_file-to-know_credential" }) {
		t.Fatalf("expected fallback hop read_file->know_credential, got %v", chainTestIDs(leads))
	}

	// An open intent carrying a lead suppresses only that lead.
	open := []*db.Node{chainTestNode(t, 50, db.KindIntent, "running", map[string]any{"summary": "run [ssti_to_execute_command@" + chainPathHost + "]"})}
	leads = SynthesizeTypedChains(TypedChainInput{Facts: facts, Findings: findings, OpenIntents: open})
	if slices.ContainsFunc(leads, func(c UnlockedChain) bool { return c.ID == "ssti_to_execute_command@"+chainPathHost }) {
		t.Fatalf("open lead is still offered: %v", chainTestIDs(leads))
	}
	if !slices.ContainsFunc(leads, func(c UnlockedChain) bool { return c.ID == "capability_path#30:read_file-to-know_signing_key" }) {
		t.Fatalf("capability path must remain while only the ssti lead is open: %v", chainTestIDs(leads))
	}

	// Variant sweeps join the same ranked window when routes are supplied.
	leads = SynthesizeTypedChains(TypedChainInput{
		Facts: facts, Findings: findings,
		Routes: []db.CanonicalRoute{{ID: 1, Authority: chainPathHost, Method: "GET", PathTemplate: "/download"}},
		Inputs: []db.CanonicalInput{{RouteID: 1, Location: "query", ParamName: "file"}},
	})
	if !slices.ContainsFunc(leads, func(c UnlockedChain) bool { return c.RuleID == "variant_sweep_path-traversal" }) {
		t.Fatalf("missing variant sweep in combined output: %v", chainTestIDs(leads))
	}
	if len(leads) > maxUnlockedChains {
		t.Fatalf("combined leads = %d, want at most %d", len(leads), maxUnlockedChains)
	}
}

func chainTestIDs(chains []UnlockedChain) []string {
	out := make([]string, 0, len(chains))
	for _, c := range chains {
		out = append(out, c.ID)
	}
	return out
}
