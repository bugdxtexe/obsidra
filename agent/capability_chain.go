package agent

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"obsidra/db"
)

// This file ports ARTEX's typed capability graph (agent/capability_chain.go and
// the capability/negative-closure parts of agent/chain_perceptor.go) onto
// Obsidra's exploration graph. It is pure and deterministic: it reads
// capability ledger nodes and finding/fact text, computes shortest paths over a
// fixed hop table, and returns leads. It never writes to the graph.

const (
	maxGrantsPerReport    = 5
	maxCapabilityPathHops = 8
	maxBridgeHeld         = 3
	grantObjectMaxRunes   = 200
	grantEvidenceMaxRunes = 300

	maxUnlockedChains       = 10
	maxUnlockedChainPaths   = 6
	chainRuleCapabilityPath = "capability_path"
)

// CapabilityKind is one verb in the shared typed capability vocabulary: what a
// worker can grant with a finding or a fact, and what CapabilityHop connects.
type CapabilityKind struct {
	Verb    string `json:"verb"`
	Meaning string `json:"meaning"`
}

// CapabilityHop says that one capability can lead to another, and how.
type CapabilityHop struct {
	From string `json:"from"`
	To   string `json:"to"`
	How  string `json:"how"`
}

// Scoped reports whether the hop leaves the host for another part of the
// declared scope.
func (h CapabilityHop) Scoped() bool {
	return h.To == "reach_scoped_service" || h.To == "access_scoped_service"
}

// capabilityKinds is the shared vocabulary of the capability ledger. A planner
// may still record any other verb; it is then matched by its words only.
var capabilityKinds = []CapabilityKind{
	{"read_file", "read files of the server"},
	{"write_file", "write or upload files on the server"},
	{"read_source", "read the application source or its repository"},
	{"read_database", "read data through the database"},
	{"write_database", "change data through the database"},
	{"request_internal", "make the server send requests to addresses it can reach"},
	{"run_script_in_browser", "run script in the browser of another user"},
	{"read_other_user_data", "read data of another user"},
	{"know_credential", "know a login that works"},
	{"know_signing_key", "know a key or secret that signs sessions, tokens or serialized data"},
	{"act_as_user", "act with the session of another user"},
	{"act_as_admin", "act with an administrator session or role"},
	{"execute_command", "run commands or code on the server"},
	{"reach_scoped_service", "reach another service or host that is declared in the task scope, such as an infrastructure or data layer"},
	{"access_scoped_service", "use a session on another service that is declared in the task scope"},
}

// capabilityHops is data, not a promise: a hop is worth one intent when its
// first capability is held, and the next one is only computed from what that
// intent granted. Of two equally short paths the one listed first wins.
var capabilityHops = []CapabilityHop{
	{"read_file", "know_signing_key", "read the application configuration, environment and key files for the secret that signs sessions or tokens"},
	{"read_file", "know_credential", "read configuration, history and backup files for a login that works"},
	{"read_file", "read_source", "read the application source through the file read"},
	{"read_source", "know_signing_key", "look for a hard-coded or committed signing secret, history included"},
	{"read_source", "know_credential", "look for a hard-coded or committed login, history included"},
	{"read_source", "execute_command", "find an input that reaches a command, template, deserialization or file inclusion sink, and trigger it"},
	{"read_source", "act_as_admin", "find a flaw in the login, role or reset logic, and use it"},
	{"read_database", "act_as_admin", "read a live session, a reset token or an administrator hash, and use it to sign in"},
	{"read_database", "know_credential", "read stored logins, and crack or reuse them"},
	{"read_database", "read_file", "read server files with the database's own file functions"},
	{"write_database", "act_as_admin", "raise the role of your own test account, or plant a session for it"},
	{"write_database", "write_file", "write a file with the database's own export functions"},
	{"request_internal", "know_credential", "read a metadata or configuration service the server can reach"},
	{"request_internal", "read_file", "try the file scheme and internal file services"},
	{"request_internal", "execute_command", "reach an internal administration or job interface that runs commands"},
	{"run_script_in_browser", "act_as_admin", "have an administrator's browser perform the action, or give you the session"},
	{"run_script_in_browser", "act_as_user", "have another user's browser perform the action, or give you the session"},
	{"read_other_user_data", "know_credential", "look in the exposed records for a reset link, an API key or a password"},
	{"read_other_user_data", "act_as_user", "use an exposed token, reset link or identifier to take the account over"},
	{"know_signing_key", "act_as_admin", "sign a session or token for an administrator"},
	{"know_signing_key", "execute_command", "sign a serialized payload the application will load"},
	{"know_credential", "act_as_admin", "sign in with it on every login surface, administration first"},
	{"know_credential", "act_as_user", "sign in with it"},
	{"act_as_user", "act_as_admin", "test role changes, administrator routes and mass assignment from this session"},
	{"act_as_user", "read_other_user_data", "replay object identifiers of other users from this session"},
	{"act_as_admin", "write_file", "use an administration feature that stores files: upload, theme, plugin, import"},
	{"act_as_admin", "execute_command", "use an administration feature that runs templates, jobs, plugins or commands"},
	{"act_as_admin", "read_database", "use an administration feature that exports or queries data"},
	{"write_file", "execute_command", "write to a place the server executes or loads"},
	{"execute_command", "read_file", "read the file with the command execution"},
	{"execute_command", "read_database", "use the application's own database configuration"},
	{"execute_command", "know_credential", "read the application's configuration and environment"},
	// From one layer to the next, only inside the declared scope. They come last,
	// so a path that stays on the host wins over an equally short one.
	{"request_internal", "reach_scoped_service", "reach another service or host declared in the task scope through it, infrastructure and data layers included, and leave out what is not declared"},
	{"execute_command", "reach_scoped_service", "reach another service or host declared in the task scope from the server, infrastructure and data layers included, and leave out what is not declared"},
	{"know_credential", "access_scoped_service", "check once per service declared in the task scope whether this test credential also opens it: no guessing, and stop at the first sign of a lockout"},
	{"reach_scoped_service", "access_scoped_service", "sign in to it with a credential already held, never with a guessed one"},
	{"access_scoped_service", "act_as_admin", "check which role that account has there, and whether it reaches an administrator one"},
	{"access_scoped_service", "read_database", "when it is a data store, read what its account can see, with one sample as proof"},
}

// CapabilityVocabulary returns a copy of the typed verb vocabulary.
func CapabilityVocabulary() []CapabilityKind {
	return slices.Clone(capabilityKinds)
}

// CapabilityHopTable returns a copy of the directed capability hop table.
func CapabilityHopTable() []CapabilityHop {
	return slices.Clone(capabilityHops)
}

// capabilityKind returns verb as a word of capabilityKinds, or "".
func capabilityKind(verb string) string {
	v := strings.NewReplacer(" ", "_", "-", "_").Replace(strings.ToLower(strings.TrimSpace(verb)))
	for _, k := range capabilityKinds {
		if k.Verb == v {
			return v
		}
	}
	return ""
}

// NormalizeCapabilityVerb maps a free-text verb ("Read File", "act-as-admin")
// onto the typed vocabulary, or returns "" when the verb is not in it.
func NormalizeCapabilityVerb(verb string) string {
	return capabilityKind(verb)
}

// CapabilityGrantsSchema is the JSON schema for capability grants attached to
// a finding or fact (report_finding / record_fact integration). It offers the
// typed verbs with their meanings and never asks for a secret value.
func CapabilityGrantsSchema() map[string]any {
	return capabilityGrantsSchema()
}

func capabilityGrantsSchema() map[string]any {
	verbs := make([]string, 0, len(capabilityKinds))
	meanings := make([]string, 0, len(capabilityKinds))
	for _, k := range capabilityKinds {
		verbs = append(verbs, k.Verb)
		meanings = append(meanings, k.Verb+" = "+k.Meaning)
	}
	return map[string]any{
		"type": "array", "maxItems": maxGrantsPerReport,
		"description": "optional: the powers over the target this proves and a later step can use. The next step of an exploit chain is computed from them. Only what you saw work.",
		"items": obj(map[string]any{
			"verb":   map[string]any{"type": "string", "enum": verbs, "description": strings.Join(meanings, "; ")},
			"object": str("what exactly, with its host or URL. Never a password, token or key itself: say where it is stored"),
			"holder": str("optional: with which identity it works, e.g. anonymous, member session (default attacker)"),
		}, "verb", "object"),
	}
}

// CapabilityGrant is one capability a worker declares with the finding or fact
// that proves it.
type CapabilityGrant struct {
	Verb   string `json:"verb"`
	Object string `json:"object"`
	Holder string `json:"holder,omitempty"`
}

// RejectedCapabilityGrant names why a grant was refused, by its index in the
// submitted list.
type RejectedCapabilityGrant struct {
	Index  int    `json:"index"`
	Verb   string `json:"verb"`
	Reason string `json:"reason"`
}

// ValidateCapabilityGrants normalizes and bounds a worker's grants without
// touching the graph. Unknown verbs, empty objects, and grants past the
// per-report cap are rejected by name; the caller decides how to persist the
// accepted ones. Holder defaults to "attacker".
func ValidateCapabilityGrants(grants []CapabilityGrant) (accepted []CapabilityGrant, rejected []RejectedCapabilityGrant) {
	for i, g := range grants {
		kind := capabilityKind(g.Verb)
		object := clipChainStr(g.Object, grantObjectMaxRunes)
		switch {
		case i >= maxGrantsPerReport:
			rejected = append(rejected, RejectedCapabilityGrant{Index: i, Verb: g.Verb, Reason: fmt.Sprintf("at most %d grants per report", maxGrantsPerReport)})
			continue
		case kind == "":
			rejected = append(rejected, RejectedCapabilityGrant{Index: i, Verb: g.Verb, Reason: "unknown verb: use one of the values of the schema"})
			continue
		case object == "":
			rejected = append(rejected, RejectedCapabilityGrant{Index: i, Verb: g.Verb, Reason: "object is required: say what exactly, with its host"})
			continue
		}
		holder := clipChainStr(g.Holder, grantObjectMaxRunes)
		if holder == "" {
			holder = "attacker"
		}
		accepted = append(accepted, CapabilityGrant{Verb: kind, Object: object, Holder: holder})
	}
	return accepted, rejected
}

// CapabilityNodePayload builds the fact payload for a held capability granted
// by a finding or fact. The caller persists it with ExplorationStore.AddNode
// and links the proving node with RelDerivedFrom. verified must only be true
// when the server tied the proof to recorded activity (a bound finding or a
// verified fact), never because the worker said so.
func CapabilityNodePayload(g CapabilityGrant, provingID int64, evidence string, verified bool) map[string]any {
	verb := capabilityKind(g.Verb)
	if verb == "" {
		verb = strings.TrimSpace(g.Verb)
	}
	holder := clipChainStr(g.Holder, grantObjectMaxRunes)
	if holder == "" {
		holder = "attacker"
	}
	object := clipChainStr(g.Object, grantObjectMaxRunes)
	p := map[string]any{
		"subtype":    db.FactSubtypeCapability,
		"status":     "held",
		"holder":     holder,
		"verb":       verb,
		"object":     object,
		"evidence":   clipRunes(evidence, grantEvidenceMaxRunes),
		"confidence": "observed",
		"verified":   verified,
		"summary":    compactCapabilitySummary("held", holder, verb, object, verified),
	}
	if provingID > 0 {
		p["proving_ids"] = []int64{provingID}
	}
	return p
}

// FindHeldCapability returns the node ID of an already-held capability that
// matches g (same holder, verb and object, case-insensitive), or 0.
func FindHeldCapability(nodes []*db.Node, g CapabilityGrant) (int64, bool) {
	want := CapabilityRef{
		Holder: clipChainStr(g.Holder, grantObjectMaxRunes), Verb: capabilityKind(g.Verb),
		Object: clipChainStr(g.Object, grantObjectMaxRunes),
	}
	if want.Holder == "" {
		want.Holder = "attacker"
	}
	for _, n := range nodes {
		if isInactiveChainNode(n) {
			continue
		}
		p, ok := isCapabilityNode(n)
		if !ok || p.Status != "held" {
			continue
		}
		if sameCapability(capabilityRefFromPayload(n.ID, p), want) {
			return n.ID, true
		}
	}
	return 0, false
}

// CapabilityRef is one capability ledger entry (or a finding-projected
// capability) with its exploration node ID. Host is set only for a capability
// read from a finding; otherwise it is derived from Object and Evidence.
type CapabilityRef struct {
	ID           int64   `json:"id"`
	Holder       string  `json:"holder,omitempty"`
	Verb         string  `json:"verb,omitempty"`
	Object       string  `json:"object,omitempty"`
	Evidence     string  `json:"evidence,omitempty"`
	Precondition string  `json:"precondition,omitempty"`
	Verified     bool    `json:"verified,omitempty"`
	Status       string  `json:"status,omitempty"`
	ProvingIDs   []int64 `json:"proving_ids,omitempty"`
	Host         string  `json:"host,omitempty"`
}

func capabilityRefFromPayload(id int64, p capabilityPayload) CapabilityRef {
	return CapabilityRef{
		ID: id, Holder: p.Holder, Verb: p.Verb, Object: p.Object, Evidence: p.Evidence,
		Precondition: p.Precondition, Verified: p.Verified, Status: p.Status,
		ProvingIDs: slices.Clone(p.ProvingIDs),
	}
}

// CollectCapabilityRefs splits a task's fact nodes into the three capability
// ledger states. Only verified held capabilities are returned as held; a
// required or closed entry is kept regardless of verification because it
// states what a goal needs or what was proven unreachable.
func CollectCapabilityRefs(nodes []*db.Node) (held, required, closed []CapabilityRef) {
	for _, n := range nodes {
		if isInactiveChainNode(n) {
			continue
		}
		p, ok := isCapabilityNode(n)
		if !ok {
			continue
		}
		ref := capabilityRefFromPayload(n.ID, p)
		switch p.Status {
		case "required":
			required = append(required, ref)
		case "closed":
			closed = append(closed, ref)
		default:
			if p.Verified {
				held = append(held, ref)
			}
		}
	}
	return held, required, closed
}

// HostName is the host the capability is about: the explicit finding host when
// set, otherwise the first host named in Object or Evidence.
func (r CapabilityRef) HostName() string {
	if h := normalizeChainHost(r.Host); h != "" {
		return h
	}
	return extractFirstHost(r.Object + " " + r.Evidence)
}

// CapabilityPathID names one hop taken toward a required capability.
func CapabilityPathID(requiredNodeID int64, hop CapabilityHop) string {
	return fmt.Sprintf("capability_path#%d:%s-to-%s", requiredNodeID, hop.From, hop.To)
}

// CapabilityPath returns the shortest path from a held capability to the kind
// of the required one, and the held capability it starts from. The path is
// empty when the kind is unknown, already held, or out of reach. closed says
// that a first hop was tried and ended negative: the search then takes another
// way.
func CapabilityPath(required CapabilityRef, held []CapabilityRef, closed func(chainID string, evidence []int64) bool) (CapabilityRef, []CapabilityHop) {
	return searchCapabilityPath(required, held, closed, false)
}

// ScopedCapabilityPath is CapabilityPath from what is held on another host
// only. Such a path has to go through a hop to another part of the declared
// scope.
func ScopedCapabilityPath(required CapabilityRef, held []CapabilityRef, closed func(chainID string, evidence []int64) bool) (CapabilityRef, []CapabilityHop) {
	return searchCapabilityPath(required, held, closed, true)
}

func searchCapabilityPath(r CapabilityRef, held []CapabilityRef, closed func(chainID string, evidence []int64) bool, elsewhere bool) (CapabilityRef, []CapabilityHop) {
	want := capabilityKind(r.Verb)
	if want == "" {
		return CapabilityRef{}, nil
	}
	if closed == nil {
		closed = func(string, []int64) bool { return false }
	}
	type place struct {
		kind string
		away bool // still on another host than the required capability
	}
	type step struct {
		start CapabilityRef
		place
		path []CapabilityHop
	}
	host := r.HostName()
	seen := map[place]bool{}
	var queue []step
	for _, h := range slices.SortedFunc(slices.Values(held), func(a, b CapabilityRef) int { return cmp.Compare(b.ID, a.ID) }) {
		at := place{capabilityKind(h.Verb), elsewhere}
		if at.kind == "" || seen[at] {
			continue
		}
		// A power over one host says nothing of another, except for those that
		// reach out by themselves.
		from := h.HostName()
		if away := from != "" && host != "" && from != host &&
			at.kind != "know_credential" && at.kind != "request_internal" && at.kind != "execute_command"; away != elsewhere {
			continue
		}
		if at.kind == want && !elsewhere {
			return CapabilityRef{}, nil
		}
		seen[at] = true
		queue = append(queue, step{start: h, place: at})
	}
	for ; len(queue) > 0; queue = queue[1:] {
		cur := queue[0]
		if len(cur.path) >= maxCapabilityPathHops {
			continue
		}
		for _, hop := range capabilityHops {
			at := place{hop.To, cur.away && !hop.Scoped()}
			if hop.From != cur.kind || seen[at] {
				continue
			}
			if len(cur.path) == 0 && closed(CapabilityPathID(r.ID, hop), []int64{cur.start.ID, r.ID}) {
				continue
			}
			path := append(slices.Clone(cur.path), hop)
			if hop.To == want && !at.away {
				return cur.start, path
			}
			seen[at] = true
			queue = append(queue, step{start: cur.start, place: at, path: path})
		}
	}
	return CapabilityRef{}, nil
}

// CapabilityPathChain is the lead for the first hop of a path. The rest of the
// path is shown, not dispatched: it holds only if the first hop does.
func CapabilityPathChain(required, start CapabilityRef, path []CapabilityHop) UnlockedChain {
	kinds := []string{path[0].From}
	for _, hop := range path {
		kinds = append(kinds, hop.To)
	}
	return UnlockedChain{
		ID:       CapabilityPathID(required.ID, path[0]),
		RuleID:   chainRuleCapabilityPath,
		Priority: 96,
		Host:     cmp.Or(required.HostName(), start.HostName()),
		Preconditions: []string{
			fmt.Sprintf("held_verified(%s:%s:%s)", start.Holder, start.Verb, start.Object),
			fmt.Sprintf("required(%s:%s:%s)", required.Holder, required.Verb, required.Object),
		},
		Path: kinds,
		NextAction: fmt.Sprintf("step 1 of %d toward %q on %q: with %s on %q, %s; expected grant: %s",
			len(path), required.Verb, required.Object, path[0].From, start.Object, path[0].How, path[0].To),
		EvidenceNodeIDs: []int64{start.ID, required.ID},
	}
}

// CapabilityBridgeCandidates returns the held capabilities to offer for a
// required one, at most maxBridgeHeld: those that share the most words with
// what is required come first, then the newest. Words cannot tell that a
// signing key forges a session, so the entry lists candidates instead of
// choosing one, and always has the newest, which is what the last round gained.
func CapabilityBridgeCandidates(required CapabilityRef, held []CapabilityRef) []CapabilityRef {
	words := func(ss ...string) []string {
		return strings.FieldsFunc(strings.ToLower(strings.Join(ss, " ")), func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r)
		})
	}
	want := words(required.Verb, required.Object, required.Precondition)
	score := func(c CapabilityRef) int {
		n := 0
		for _, w := range slices.Compact(slices.Sorted(slices.Values(words(c.Verb, c.Object)))) {
			if len(w) >= 3 && slices.Contains(want, w) {
				n++
			}
		}
		return n
	}
	var out []CapabilityRef
	for _, h := range held {
		if strings.TrimSpace(h.Verb) != "" || strings.TrimSpace(h.Object) != "" {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return nil
	}
	newest := slices.MaxFunc(out, func(a, b CapabilityRef) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(out, func(a, b CapabilityRef) int {
		return cmp.Or(cmp.Compare(score(b), score(a)), cmp.Compare(b.ID, a.ID))
	})
	if len(out) > maxBridgeHeld {
		out = out[:maxBridgeHeld]
		if !slices.ContainsFunc(out, func(c CapabilityRef) bool { return c.ID == newest.ID }) {
			out[maxBridgeHeld-1] = newest
		}
	}
	return out
}

// CapabilityBridgeChain builds the lead that offers the closest held
// capabilities for a required one when no known hop path connects them.
func CapabilityBridgeChain(required CapabilityRef, held []CapabilityRef) (UnlockedChain, bool) {
	held = CapabilityBridgeCandidates(required, held)
	if len(held) == 0 {
		return UnlockedChain{}, false
	}
	capHost := required.HostName()
	if capHost == "" {
		capHost = held[0].HostName()
	}
	c := UnlockedChain{
		ID:       fmt.Sprintf("capability_bridge#%d", required.ID),
		RuleID:   "capability_bridge",
		Priority: 95,
		Host:     capHost,
	}
	var names []string
	for _, h := range held {
		names = append(names, fmt.Sprintf("%q on %q", h.Verb, h.Object))
		c.Preconditions = append(c.Preconditions, fmt.Sprintf("held_verified(%s:%s:%s)", h.Holder, h.Verb, h.Object))
		c.EvidenceNodeIDs = append(c.EvidenceNodeIDs, h.ID)
	}
	c.Preconditions = append(c.Preconditions, fmt.Sprintf("required(%s:%s:%s)", required.Holder, required.Verb, required.Object))
	c.EvidenceNodeIDs = append(c.EvidenceNodeIDs, required.ID)
	c.NextAction = fmt.Sprintf("chain the held capability that fits (%s) toward required capability %q on %q", strings.Join(names, "; "), required.Verb, required.Object)
	return c, true
}

// CapabilitySettled reports whether nothing is left to bridge toward required:
// the same capability is held, or was recorded as unreachable after it was
// required. The ledger only grows, so the required entry itself never changes.
func CapabilitySettled(required CapabilityRef, held, closed []CapabilityRef) bool {
	return slices.ContainsFunc(held, func(h CapabilityRef) bool { return sameCapability(h, required) }) ||
		slices.ContainsFunc(closed, func(c CapabilityRef) bool { return c.ID > required.ID && sameCapability(c, required) })
}

func sameCapability(a, b CapabilityRef) bool {
	same := func(x, y string) bool { return strings.EqualFold(strings.TrimSpace(x), strings.TrimSpace(y)) }
	return same(a.Holder, b.Holder) && same(a.Verb, b.Verb) && same(a.Object, b.Object)
}

// IntentSeeksCapability reports whether an active intent already goes for the
// required capability: its gains name it, or its summary does, on that host or
// on none. A one-word verb ("read") is in too many summaries to mean anything
// alone, so it counts only together with the object.
func IntentSeeksCapability(in *db.Node, required CapabilityRef, host string) bool {
	if isInactiveChainNode(in) {
		return false
	}
	var p struct {
		Summary string            `json:"summary"`
		Gains   []json.RawMessage `json:"gains"`
	}
	if json.Unmarshal(in.Payload, &p) != nil {
		return false
	}
	for _, g := range p.Gains {
		if pid(g) == required.ID {
			return true
		}
		var c CapabilityRef
		if json.Unmarshal(g, &c) == nil && c.Verb != "" {
			c.Holder = required.Holder
			if sameCapability(c, required) {
				return true
			}
		}
	}
	text := strings.ToLower(p.Summary)
	if h := extractFirstHost(text); host != "" && h != "" && !strings.Contains(text, host) {
		return false
	}
	spaced := func(s string) string {
		return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "_", " ")
	}
	text = spaced(text)
	verb, object := spaced(required.Verb), spaced(required.Object)
	if verb == "" || isAlphaNumWord(verb) && object != "" {
		return (verb == "" || containsWord(text, verb)) && containsWord(text, object)
	}
	return containsWord(text, verb)
}

// UnlockedChain is a deterministic multi-step exploitation lead inferred from
// observed facts, findings, verified capabilities and the fixed tables
// (capabilityHops, findingPowers, findingPairs). It is a lead, never proof.
type UnlockedChain struct {
	// ID names the chain across rounds. The planner copies it into the summary
	// of the intent it dispatches, which is how intent suppression recognises a
	// chain that is in progress or closed.
	ID              string   `json:"chain_id"`
	RuleID          string   `json:"rule_id"`
	Priority        int      `json:"priority"`
	Host            string   `json:"host,omitempty"`
	Preconditions   []string `json:"preconditions"`
	Path            []string `json:"path,omitempty"` // capability kinds from the held one to the required one
	NextAction      string   `json:"next_action"`
	EvidenceNodeIDs []int64  `json:"evidence_node_ids,omitempty"`
	// Assumed marks a lead that rests on what a finding class usually gives
	// (findingPowers) rather than a declared, verified capability.
	Assumed bool `json:"assumed,omitempty"`
	// Pair marks a lead opened by two findings together (findingPairs).
	Pair bool `json:"pair,omitempty"`
}

// ChainHistory is what earlier rounds did: the task's intents and the
// intent -> yielded fact/finding edges. The zero value means no history.
type ChainHistory struct {
	Intents  []*db.Node
	YieldsOf map[int64][]int64
}

// ChainHistoryFromEdges indexes intent -> yielded edges for ChainHistory.
func ChainHistoryFromEdges(intents []*db.Node, edges []db.Edge) ChainHistory {
	yields := map[int64][]int64{}
	for _, e := range edges {
		if e.Rel == db.RelYields {
			yields[e.From] = append(yields[e.From], e.To)
		}
	}
	return ChainHistory{Intents: intents, YieldsOf: yields}
}

// SteeredChain records that an intent was steered to a chain while it ran.
// Obsidra does not persist steer marks yet; the shape is accepted when present
// so steered-chain suppression works unchanged once it does.
type SteeredChain struct {
	ID    string `json:"id"`
	After int64  `json:"after"` // the newest node when the intent was steered
}

func steeredSince(in *db.Node, id string) (int64, bool) {
	if in == nil {
		return 0, false
	}
	var p struct {
		Chains []SteeredChain `json:"steered_chains"`
	}
	if json.Unmarshal(in.Payload, &p) != nil {
		return 0, false
	}
	for _, c := range p.Chains {
		if strings.EqualFold(c.ID, id) {
			return c.After, true
		}
	}
	return 0, false
}

// IntentNamesChain reports whether the summary of an intent carries the chain
// ID as a whole: capability_bridge#1 is not in capability_bridge#12, nor the
// ID of a host in the one of a longer host name.
func IntentNamesChain(in *db.Node, id string) bool {
	if in == nil || id == "" {
		return false
	}
	var p struct {
		Summary string `json:"summary"`
	}
	if json.Unmarshal(in.Payload, &p) != nil {
		return false
	}
	name := func(b byte) bool {
		return b == '-' || b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z'
	}
	text := strings.ToLower(p.Summary)
	id = strings.ToLower(id)
	for from := 0; ; {
		i := strings.Index(text[from:], id)
		if i < 0 {
			return false
		}
		start, rest := from+i, text[from+i+len(id):]
		longer := rest != "" && (name(rest[0]) || len(rest) > 1 && (rest[0] == '.' || rest[0] == ':') && name(rest[1]))
		if !longer && (start == 0 || !name(text[start-1])) {
			return true
		}
		from = start + 1
	}
}

// IntentCarriesChain reports whether an intent was dispatched for the chain,
// or steered to it since.
func IntentCarriesChain(in *db.Node, id string) bool {
	_, steered := steeredSince(in, id)
	return steered || IntentNamesChain(in, id)
}

// isInactiveChainNode reports whether a node was superseded, dismissed or
// deleted and therefore must not feed a chain.
func isInactiveChainNode(n *db.Node) bool {
	if n == nil {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(n.State)) {
	case "superseded", "dismissed", "deleted", "retracted":
		return true
	}
	return false
}

// isUntrustedChainFact reports whether a fact merely relays target-planted
// text (target_response / dnslog). Such text neither unlocks nor closes a
// chain.
func isUntrustedChainFact(n *db.Node, p map[string]any) bool {
	if src, _ := p["source"].(string); strings.EqualFold(strings.TrimSpace(src), factSourceTargetResponse) {
		return true
	}
	if n != nil && strings.EqualFold(strings.TrimSpace(n.Origin), "dnslog") {
		return true
	}
	if orig, _ := p["origin"].(string); strings.EqualFold(strings.TrimSpace(orig), "dnslog") {
		return true
	}
	return false
}

// chainFactNegative classifies one yielded fact for negative closure. Obsidra
// record_fact stores no structured outcome field, so a fact is negative when
// its payload carries outcome=negative OR its summary reads as a negative
// conclusion. Any other fact counts as progress (other=true). A negative that
// names untested dimensions leaves work to do, so other is true too.
func chainFactNegative(n *db.Node, p map[string]any) (negative, other bool) {
	if p == nil {
		return false, false
	}
	if capP, ok := isCapabilityNode(n); ok {
		if capP.Status == "held" && capP.Verified {
			other = true
		}
		return false, other
	}
	if isNonObservationChainFact(n, p) {
		return false, false
	}
	untrusted := isUntrustedChainFact(n, p)
	outcome, _ := p["outcome"].(string)
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case "negative":
		if !untrusted {
			negative = true
		}
		if scope, ok := p["observation_scope"].(map[string]any); ok {
			if dims, ok := scope["untested_dimensions"].([]any); ok && len(dims) > 0 {
				other = true
			}
		}
		if dims, ok := p["untested_dimensions"].([]any); ok && len(dims) > 0 {
			other = true
		}
		return negative, other
	case "verified", "blocked", "incomplete":
		return false, true
	}
	if untrusted {
		return false, false
	}
	summary, _ := p["summary"].(string)
	if isNegativeChainSummary(summary) {
		// record_fact guidance: an inferred negative means the means were not
		// exhausted or the evidence is weak, so it must not close a chain.
		if conf, _ := p["confidence"].(string); strings.EqualFold(strings.TrimSpace(conf), "inferred") {
			return false, true
		}
		return true, false
	}
	return false, true
}

// isNegativeChainSummary recognises a fact summary that states a probe ended
// negative. It deliberately refuses positive-context phrases ("no auth
// required", "bypass", "extracted", "returned 200") so a success is never
// mistaken for a dead end.
func isNegativeChainSummary(summary string) bool {
	s := strings.ToLower(strings.TrimSpace(summary))
	if s == "" {
		return false
	}
	for _, pos := range []string{
		"no auth", "no authentication", "without auth", "unauthenticated", "no login required",
		"successfully", "succeeded", "confirmed", "extracted", "obtained", "leaked", "bypass",
		"returned 200", "200 ok", "is vulnerable", "was vulnerable", "found vulnerable",
	} {
		if strings.Contains(s, pos) {
			return false
		}
	}
	for _, neg := range negativeCapabilityMarkers {
		if neg == "untested" || neg == "not yet tested" {
			continue
		}
		if strings.Contains(s, neg) {
			return true
		}
	}
	for _, neg := range strongNegativeMarkers {
		if strings.Contains(s, neg) {
			return true
		}
	}
	for _, prefix := range []string{
		"no ", "not ", "none", "nothing ", "without ", "unable to ", "failed ", "failure ",
		"cannot ", "can't ", "could not ", "couldn't ", "did not ", "didn't ", "does not ", "doesn't ",
		"blocked", "denied", "forbidden", "rejected", "clean negative", "negative", "0 ", "zero ",
	} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// ClosedNegative reports whether a finished intent that carried the chain's ID
// ended negative: at least one fact with a negative conclusion, and no
// finding, no verified held capability, and no work left to do (a blocked or
// incomplete fact, or a negative one that lists untested dimensions).
// Evidence newer than that intent, other than what it wrote itself, reopens
// the chain. A negative fact that only relays target text does not close
// anything: such text does not unlock a chain either. For an intent steered to
// the chain while it ran, all of this starts at that moment.
func (h ChainHistory) ClosedNegative(c UnlockedChain, facts, findings []*db.Node) bool {
	for _, in := range h.Intents {
		if in == nil || in.State != "done" || !IntentCarriesChain(in, c.ID) {
			continue
		}
		since, yields := in.ID, h.YieldsOf[in.ID]
		if after, ok := steeredSince(in, c.ID); ok {
			since = after
			yields = slices.DeleteFunc(slices.Clone(yields), func(id int64) bool { return id <= after })
		}
		if slices.ContainsFunc(c.EvidenceNodeIDs, func(id int64) bool { return id > since && !slices.Contains(yields, id) }) {
			continue
		}
		negative, other := false, false
		for _, n := range facts {
			if n == nil || !slices.Contains(yields, n.ID) || isInactiveChainNode(n) {
				continue
			}
			var p map[string]any
			_ = json.Unmarshal(n.Payload, &p)
			neg, oth := chainFactNegative(n, p)
			negative = negative || neg
			other = other || oth
		}
		for _, n := range findings {
			if n == nil || !slices.Contains(yields, n.ID) || isInactiveChainNode(n) {
				continue
			}
			var p map[string]any
			_ = json.Unmarshal(n.Payload, &p)
			status, _ := p["status"].(string)
			other = other || !isDismissedFindingStatus(status)
		}
		if negative && !other {
			return true
		}
	}
	return false
}

// ChainSuppressed reports whether an open intent already carries the chain or
// a finished intent ended it negative.
func ChainSuppressed(c UnlockedChain, openIntents, facts, findings []*db.Node, h ChainHistory) bool {
	if slices.ContainsFunc(openIntents, func(in *db.Node) bool {
		return !isInactiveChainNode(in) && IntentCarriesChain(in, c.ID)
	}) {
		return true
	}
	return h.ClosedNegative(c, facts, findings)
}

// activeChainIntents keeps only open/running/paused intents from a mixed list,
// so callers can pass allIntentNodes() without finished intents suppressing
// fresh leads.
func activeChainIntents(nodes []*db.Node) []*db.Node {
	var out []*db.Node
	for _, n := range nodes {
		if n == nil || isInactiveChainNode(n) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(n.State)) {
		case "done", "blocked", "exhausted", "stopped":
			continue
		}
		out = append(out, n)
	}
	return out
}

// --- small host/text helpers adapted from ARTEX chain_perceptor.go ---

func normalizeChainHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		}
	}
	if u, err := url.Parse("http://" + raw); err == nil && u.Hostname() != "" {
		return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	}
	if ip := net.ParseIP(raw); ip != nil {
		return strings.ToLower(ip.String())
	}
	return strings.ToLower(strings.TrimSuffix(raw, "."))
}

func chainHostLabel(host string) string {
	if host == "" {
		return "unknown_host"
	}
	return host
}

var nonHostFileExtensions = map[string]bool{
	"py": true, "go": true, "js": true, "ts": true, "tsx": true, "jsx": true,
	"mjs": true, "cjs": true, "mts": true, "cts": true, "map": true,
	"rb": true, "php": true, "jsp": true, "asp": true, "aspx": true, "java": true,
	"html": true, "htm": true, "css": true, "scss": true,
	"json": true, "yaml": true, "yml": true, "xml": true, "toml": true,
	"ini": true, "cfg": true, "conf": true, "env": true,
	"txt": true, "md": true, "log": true, "csv": true, "sql": true, "db": true, "sqlite": true,
	"sh": true, "bash": true, "zsh": true, "ps1": true, "bat": true,
	"exe": true, "dll": true, "so": true, "bin": true, "jar": true, "war": true, "apk": true,
	"zip": true, "tar": true, "gz": true, "tgz": true, "rar": true, "7z": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "ico": true, "pdf": true,
	"pem": true, "key": true, "crt": true, "cer": true, "p12": true,
	"bak": true, "old": true, "tmp": true, "swp": true, "lock": true,
}

func trimHostToken(tok string) string {
	tok = strings.Trim(tok, ".,;:'\"(){}")
	if strings.HasPrefix(tok, "[") {
		if closeIdx := strings.IndexByte(tok, ']'); closeIdx > 1 && net.ParseIP(tok[1:closeIdx]) != nil {
			return tok
		}
		tok = strings.Trim(tok, "[]")
	} else {
		tok = strings.TrimRight(tok, "]")
	}
	return tok
}

func isValidChainPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func isValidChainDNSLabel(lbl string) bool {
	if lbl == "" || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
		return false
	}
	for i := 0; i < len(lbl); i++ {
		c := lbl[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func parseSchemelessHostToken(tok string) string {
	if tok == "" || strings.HasPrefix(tok, "/") || strings.HasPrefix(tok, ".") || strings.Contains(tok, "://") {
		return ""
	}
	authority := tok
	hasPath := false
	if cut := strings.IndexAny(tok, "/?#"); cut >= 0 {
		authority = tok[:cut]
		hasPath = tok[cut] == '/'
	}
	if authority == "" || strings.Contains(authority, "@") || strings.ContainsAny(authority, " \t\r\n\\=;'\"") {
		return ""
	}
	if strings.HasPrefix(authority, "[") {
		if host, port, err := net.SplitHostPort(authority); err == nil {
			if net.ParseIP(host) != nil && isValidChainPort(port) {
				return strings.ToLower(host)
			}
			return ""
		}
		if strings.HasSuffix(authority, "]") {
			inner := authority[1 : len(authority)-1]
			if net.ParseIP(inner) != nil {
				return strings.ToLower(inner)
			}
		}
		return ""
	}
	host := authority
	hasPort := false
	if colons := strings.Count(authority, ":"); colons == 1 {
		h, port, err := net.SplitHostPort(authority)
		if err != nil || !isValidChainPort(port) {
			return ""
		}
		host = h
		hasPort = true
	} else if colons > 1 {
		if net.ParseIP(authority) != nil {
			return strings.ToLower(authority)
		}
		return ""
	}
	low := strings.ToLower(strings.TrimSuffix(host, "."))
	if low == "" {
		return ""
	}
	if low == "localhost" {
		return "localhost"
	}
	if strings.Count(low, ".") == 3 && net.ParseIP(low) != nil {
		return low
	}
	if !strings.Contains(low, ".") {
		if hasPort && hasPath && isValidChainDNSLabel(low) {
			return low
		}
		return ""
	}
	labels := strings.Split(low, ".")
	hasAlpha := false
	for _, lbl := range labels {
		if !isValidChainDNSLabel(lbl) {
			return ""
		}
		for i := 0; i < len(lbl); i++ {
			if lbl[i] >= 'a' && lbl[i] <= 'z' {
				hasAlpha = true
				break
			}
		}
	}
	if !hasAlpha {
		return ""
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return ""
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return ""
		}
	}
	if nonHostFileExtensions[tld] {
		return ""
	}
	return low
}

// extractFirstHost returns the first explicit URL host, or the first
// scheme-less host token, in text.
func extractFirstHost(text string) string {
	fields := strings.Fields(text)
	for _, raw := range fields {
		tok := trimHostToken(raw)
		if strings.Contains(tok, "://") {
			if u, err := url.Parse(tok); err == nil && u.Hostname() != "" {
				return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
			}
		}
	}
	for _, raw := range fields {
		tok := trimHostToken(raw)
		if h := parseSchemelessHostToken(tok); h != "" {
			return h
		}
	}
	return ""
}

func isAlphaNumWord(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')) {
			return false
		}
	}
	return true
}

// containsWord reports whether one of words stands in haystack as a whole
// word, or as its plural in "s". haystack and words are lower case.
func containsWord(haystack string, words ...string) bool {
	alnum := func(b byte) bool { return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' }
	for _, w := range words {
		if w == "" {
			continue
		}
		for from := 0; ; {
			i := strings.Index(haystack[from:], w)
			if i < 0 {
				break
			}
			start, end := from+i, from+i+len(w)
			if end < len(haystack) && haystack[end] == 's' {
				end++
			}
			if (start == 0 || !alnum(haystack[start-1])) && (end == len(haystack) || !alnum(haystack[end])) {
				return true
			}
			from = start + 1
		}
	}
	return false
}

// clipRunes trims s to at most limit runes without splitting one.
func clipRunes(s string, limit int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return string([]rune(s)[:limit])
}
