package jsanalysis

// Deterministic JavaScript -> API contract bindings.
//
// This is the "JS surgery" layer that sits between raw bundle extraction and
// the class-specific probers. It does not fetch anything and never treats a
// signal as a finding: it binds parameters, client auth flags, HTTP verbs,
// GraphQL operations, server-action ids and URL sinks to source-linked
// endpoint occurrences, then emits ranked hypotheses with the negative
// controls the downstream proof needs.
//
// The structural ideas are adapted from HACKBOT's jsx.sh / authz_rank
// (reference-only; see docs/hackbot-portswigger-steals-2026-12-16.md). All
// weights here are local heuristics: they decide where to look first, never
// whether something is true.

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

const (
	maxContractEndpoints     = 160
	maxContractParams        = 200
	maxContractAuthEndpoints = 100
	maxContractHiddenParams  = 120
	maxContractHypotheses    = 120
	maxContractGraphQL       = 80
	maxContractServerActions = 80
	maxContractTenantHeaders = 20
)

// ContractEndpointParam is one object-reference or property carrier bound to
// an endpoint occurrence. File/line cite the JavaScript that created it.
type ContractEndpointParam struct {
	Endpoint   string `json:"endpoint"`
	Method     string `json:"method,omitempty"`
	Param      string `json:"param"`
	ParamType  string `json:"param_type"` // idor | reference | pii | privileged | enum
	Source     string `json:"source"`     // request_object | query_string | route_template | carrier | url_search_params | form_data
	SourceFile string `json:"source_file"`
	Line       int    `json:"line"`
	Write      bool   `json:"write,omitempty"`
}

// ContractAuthEndpoint is a client-declared auth/permission boolean bound to
// an endpoint. An insecure value is the highest-confidence lead this layer
// emits, but it is still only a lead: the server must actually authorize.
type ContractAuthEndpoint struct {
	Endpoint   string `json:"endpoint"`
	Method     string `json:"method,omitempty"`
	AuthFlag   string `json:"auth_flag"`
	AuthValue  string `json:"auth_value"`
	Severity   string `json:"severity"` // HIGH for an insecure declaration
	SourceFile string `json:"source_file"`
	Line       int    `json:"line"`
}

// ContractHTTPCall is one evidenced client call with its CRUD class. A write
// verb on a parameterized path is tagged IDOR-WRITE (IDORWrite).
type ContractHTTPCall struct {
	Method     string `json:"method"`
	Endpoint   string `json:"endpoint"`
	CRUD       string `json:"crud_type"` // read | create | update | delete | unknown
	IDORWrite  bool   `json:"idor_write,omitempty"`
	SourceFile string `json:"source_file"`
	Line       int    `json:"line"`
}

// ContractGraphQLOperation is a named operation, optionally with the
// persisted-query hash/document id used by the client (APQ).
type ContractGraphQLOperation struct {
	Name          string `json:"name,omitempty"`
	Kind          string `json:"kind"` // query | mutation | subscription | persisted_query
	PersistedHash string `json:"persisted_hash,omitempty"`
	DocumentID    string `json:"document_id,omitempty"`
	SourceFile    string `json:"source_file"`
	Line          int    `json:"line"`
}

// ContractServerAction is a Next.js-style server-action id: a POST-only RPC
// whose server-side authorization may differ from the API it wraps.
type ContractServerAction struct {
	ID         string `json:"id"`
	SourceFile string `json:"source_file"`
	Line       int    `json:"line"`
}

// ContractHiddenParam is a request/response property name mined from call
// sites, query strings or route templates. It records no values.
type ContractHiddenParam struct {
	Param      string  `json:"param"`
	ParamType  string  `json:"param_type,omitempty"`
	Endpoint   string  `json:"endpoint,omitempty"`
	Method     string  `json:"method,omitempty"`
	Source     string  `json:"source"`
	Confidence float64 `json:"confidence"`
	SourceFile string  `json:"source_file"`
	Line       int     `json:"line"`
}

// ContractHypothesis is one source-linked, ranked lead with the controls the
// proof needs. Confidence is a triage prior only; no hypothesis is a finding.
type ContractHypothesis struct {
	ID             string   `json:"id"`
	Class          string   `json:"class"` // BOLA | BAC | BOPLA | UNAUTH | SSRF
	Technique      string   `json:"technique"`
	Endpoint       string   `json:"endpoint"`
	Method         string   `json:"method,omitempty"`
	Param          string   `json:"param,omitempty"`
	Test           string   `json:"test"`
	Why            string   `json:"why"`
	Confidence     float64  `json:"confidence"`
	Write          bool     `json:"write,omitempty"`
	NeededControls []string `json:"needed_controls"`
	SourceFile     string   `json:"source_file"`
	Line           int      `json:"line"`
}

// ContractReport is the deterministic contract summary for one analyzed body
// (and its recovered source-map sources).
type ContractReport struct {
	HTTPCalls      []ContractHTTPCall         `json:"http_calls,omitempty"`
	EndpointParams []ContractEndpointParam    `json:"endpoint_params,omitempty"`
	AuthEndpoints  []ContractAuthEndpoint     `json:"auth_endpoints,omitempty"`
	HiddenParams   []ContractHiddenParam      `json:"hidden_params,omitempty"`
	GraphQL        []ContractGraphQLOperation `json:"graphql,omitempty"`
	ServerActions  []ContractServerAction     `json:"server_actions,omitempty"`
	TenantHeaders  []string                   `json:"tenant_headers,omitempty"`
	Hypotheses     []ContractHypothesis       `json:"hypotheses,omitempty"`
}

func (c ContractReport) empty() bool {
	return len(c.HTTPCalls) == 0 && len(c.EndpointParams) == 0 && len(c.AuthEndpoints) == 0 &&
		len(c.HiddenParams) == 0 && len(c.GraphQL) == 0 && len(c.ServerActions) == 0 &&
		len(c.TenantHeaders) == 0 && len(c.Hypotheses) == 0
}

type endpointOccurrence struct {
	key      string
	endpoint string
	path     string
	method   string
	offset   int
	line     int
	write    bool
	api      bool
}

var (
	contractCallPrefixRe  = regexp.MustCompile(`(?:\.|axios\.|\$\.)(get|post|put|patch|delete|head|options)\s*\(\s*$`)
	contractFetchRe       = regexp.MustCompile(`\bfetch\s*\(\s*$`)
	contractMethodRe      = regexp.MustCompile(`(?i)\bmethod\s*:\s*["'\x60](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'\x60]`)
	contractAPIPrefixRe   = regexp.MustCompile(`^/(?:api|rest|graphql|gql|v[0-9]+|internal|admin|auth|oauth|backend|service|services|rpc|trpc|ws|socket|files|upload|download|webhook|webhooks|notifications|search|users?|accounts?|orders?|payments?|billing|settings|profile|me|sessions?|login|logout|register|invite|invitations|assets|media|reports?|export|import)(?:/|$)`)
	contractPlaceholderRe = regexp.MustCompile(`\$\{[^}]+\}|(?:^|/):[A-Za-z_][A-Za-z0-9_]*|(?:^|/)\{[^}]+\}`)
	contractAssetExtRe    = regexp.MustCompile(`(?i)\.(?:js|mjs|cjs|jsx|ts|tsx|css|scss|less|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|map|wasm|mp4|mp3|wav|avi|mov|zip|gz|pdf)$`)
	contractNearCallRe    = regexp.MustCompile(`(?:\.(?:get|post|put|patch|delete|head|options)\s*\(|\bfetch\s*\(|\baxios\b|\brequest\s*\(|\$http\b|\buseQuery\b|\buseMutation\b|\btrpc\.|\bgraphql\b)`)

	contractRequestObjectRe = regexp.MustCompile(`(?:params|data|body|query|variables|payload|formData|form)\s*:\s*\{`)
	contractObjectKeyRe     = regexp.MustCompile(`["']?([A-Za-z_$][A-Za-z0-9_$]*)["']?\s*:`)
	contractSearchParamsRe  = regexp.MustCompile(`(?:searchParams|urlSearchParams|formData|form)\s*\.\s*(?:append|set|get)\s*\(\s*["']([A-Za-z_$][A-Za-z0-9_$]*)["']`)
	contractRouteParamRe    = regexp.MustCompile(`\$\{([A-Za-z_$][A-Za-z0-9_$]*)\}|(?:^|/):([A-Za-z_$][A-Za-z0-9_$]*)|(?:^|/)\{([A-Za-z_$][A-Za-z0-9_$]*)\}`)

	contractCarrierRe = regexp.MustCompile(`\b(?:[a-z][A-Za-z0-9_]*(?:Id|ID|_id)|id|uuid|guid|slug|code|reference|ref|objectId|object_id|[a-zA-Z0-9]+_id)\b`)
	contractPIIRe     = regexp.MustCompile(`(?i)\b(?:e_?mail|username|user_name|phone|mobile|msisdn|address|street|zip|postal|ssn|dob|birth_?date|passport|card_?number|iban|full_?name|first_?name|last_?name)\b`)
	contractPrivRe    = regexp.MustCompile(`(?i)\b(?:role|roles|is_?admin|admin|super_?user|superuser|permissions?|access_?level|plan|tier|verified|is_?verified|balance|credits?|price|amount|limit|quota|feature_?flags?|entitlements?)\b`)
	contractEnumRe    = regexp.MustCompile(`(?i)\b(?:type|status|kind|category|scope|state|mode|sort|filter|tenant|org|organization|workspace|account|team|project|site|group)\b`)

	contractAuthFalseRe = regexp.MustCompile(`(?i)\b(auth|requiresauth|requireauth|needsauth|authrequired|authenticated|isauthenticated)\s*[:=]\s*(!1|false|0|["']false["'])`)
	contractAuthTrueRe  = regexp.MustCompile(`(?i)\b(skipauth|noauth|allowanonymous|anonymous|public|ispublic|unauthenticated|disableauth|bypassauth)\s*[:=]\s*(!0|true|1|["']true["'])`)

	contractGraphQLOpRe   = regexp.MustCompile(`\b(query|mutation|subscription)\s+([A-Z][A-Za-z0-9_]{2,64})\s*[({]`)
	contractPersistHashRe = regexp.MustCompile(`(?i)(?:sha256hash|persisted_?query(?:sha256)?|query_?hash)\s*[:=]\s*["']([0-9a-f]{64})["']`)
	contractDocumentIDRe  = regexp.MustCompile(`(?i)documentId\s*[:=]\s*["']([A-Za-z0-9_-]{8,80})["']`)
	contractServerRefRe   = regexp.MustCompile(`createServerReference\s*\(\s*["']([0-9a-fA-F]{16,64})["']`)
	contractNextActionRe  = regexp.MustCompile(`(?i)["']Next-Action["']\s*[:,]\s*["']([0-9a-fA-F]{16,64})["']`)
	contractTenantHdrRe   = regexp.MustCompile(`(?i)\bX-(?:Tenant|Organization|Org|Account|Workspace|Company|Project)-Id\b`)
	contractURLSinkRe     = regexp.MustCompile(`(?i)^(?:webhook|callback|proxy|import|fetch|preview|avatar|image|url|uri|endpoint|host|target|destination|dest)$|^(?:webhook|callback|proxy|import|preview|avatar|image|target)(?:_?url|Url|URL|_?uri|Uri|URI)$`)
)

// extractContracts scans one JavaScript body and returns the source-linked
// bindings and hypotheses it can evidence. hostFilter, when set, drops
// absolute endpoints outside the accepted hosts; relative references keep
// their unresolved path so no origin is invented.
func extractContracts(body []byte, fileURL string, resolver referenceResolver, filter *hostFilter) ContractReport {
	var out ContractReport
	if len(body) == 0 {
		return out
	}
	lines := newLineIndex(body)
	occ := scanEndpointOccurrences(body, fileURL, resolver, filter)
	if len(occ) == 0 {
		// Still mine auth flags/GraphQL/server actions? Without an endpoint there
		// is nothing to bind them to, and unbound flags are noise.
		return out
	}
	occ = occ[:min(len(occ), 600)]

	for _, o := range occ {
		crud := "unknown"
		switch strings.ToUpper(o.method) {
		case "GET", "HEAD", "OPTIONS":
			crud = "read"
		case "POST":
			crud = "create"
		case "PUT", "PATCH":
			crud = "update"
		case "DELETE":
			crud = "delete"
		}
		out.HTTPCalls = append(out.HTTPCalls, ContractHTTPCall{
			Method: o.method, Endpoint: o.endpoint, CRUD: crud,
			IDORWrite:  o.write && contractPlaceholderRe.MatchString(o.path),
			SourceFile: fileURL, Line: o.line,
		})
	}
	seenCall := map[string]bool{}
	calls := out.HTTPCalls[:0]
	for _, c := range out.HTTPCalls {
		key := c.Method + "|" + c.Endpoint + "|" + c.SourceFile
		if seenCall[key] {
			continue
		}
		seenCall[key] = true
		calls = append(calls, c)
	}
	out.HTTPCalls = calls

	type paramHit struct {
		name   string
		offset int
		line   int
		source string
	}
	var paramHits []paramHit
	// 1. Carrier identifiers bound to the nearest endpoint.
	for _, loc := range contractCarrierRe.FindAllStringIndex(string(body), -1) {
		paramHits = append(paramHits, paramHit{name: string(body[loc[0]:loc[1]]), offset: loc[0], line: lines.lineAt(loc[0]), source: "carrier"})
	}
	// 2. Request object keys near an endpoint.
	seenObjectSpan := map[int]bool{}
	for _, loc := range contractRequestObjectRe.FindAllIndex(body, -1) {
		if seenObjectSpan[loc[0]] {
			continue
		}
		seenObjectSpan[loc[0]] = true
		end := contractObjectEnd(body, loc[1]-1)
		if end <= loc[1] || end-loc[1] > 1500 {
			end = min(len(body), loc[1]+800)
		}
		inner := body[loc[1]:end]
		base := loc[1]
		for _, k := range contractObjectKeyRe.FindAllSubmatchIndex(inner, -1) {
			name := string(inner[k[2]:k[3]])
			if !isParamName(name) {
				continue
			}
			paramHits = append(paramHits, paramHit{name: name, offset: base + k[0], line: lines.lineAt(base + k[0]), source: "request_object"})
		}
	}
	// 3. URLSearchParams / FormData names.
	for _, m := range contractSearchParamsRe.FindAllSubmatchIndex(body, -1) {
		paramHits = append(paramHits, paramHit{name: string(body[m[2]:m[3]]), offset: m[0], line: lines.lineAt(m[0]), source: "url_search_params"})
	}

	seenEP := map[string]bool{}
	seenHidden := map[string]bool{}
	addEndpointParam := func(o *endpointOccurrence, name, source string, line int, confidence float64) {
		if o == nil || name == "" {
			return
		}
		ptype := classifyContractParam(name)
		if ptype == "" {
			return
		}
		key := o.endpoint + "|" + o.method + "|" + name
		if seenEP[key] {
			return
		}
		seenEP[key] = true
		out.EndpointParams = append(out.EndpointParams, ContractEndpointParam{
			Endpoint: o.endpoint, Method: o.method, Param: name, ParamType: ptype,
			Source: source, SourceFile: fileURL, Line: line, Write: o.write,
		})
	}
	addHidden := func(o *endpointOccurrence, name, source, ptype string, line int, conf float64) {
		if name == "" || !isParamName(name) {
			return
		}
		ep, method := "", ""
		if o != nil {
			ep, method = o.endpoint, o.method
		}
		key := ep + "|" + name + "|" + source
		if seenHidden[key] {
			return
		}
		seenHidden[key] = true
		out.HiddenParams = append(out.HiddenParams, ContractHiddenParam{
			Param: name, ParamType: ptype, Endpoint: ep, Method: method,
			Source: source, Confidence: conf, SourceFile: fileURL, Line: line,
		})
	}

	for _, h := range paramHits {
		o := nearestEndpoint(occ, h.offset, h.line)
		if o == nil {
			// Unbound hidden request keys are still useful for parameter mining,
			// but only for explicit request-object/URLSearchParams sites.
			if h.source == "request_object" || h.source == "url_search_params" {
				ptype := classifyContractParam(h.name)
				conf := 0.35
				if ptype != "" {
					conf = 0.5
				}
				addHidden(nil, h.name, h.source, ptype, h.line, conf)
			}
			continue
		}
		ptype := classifyContractParam(h.name)
		conf := 0.3
		switch h.source {
		case "request_object":
			conf = 0.55
		case "url_search_params":
			conf = 0.45
		}
		addEndpointParam(o, h.name, h.source, h.line, conf)
		if h.source == "request_object" || h.source == "url_search_params" {
			addHidden(o, h.name, h.source, ptype, h.line, conf)
		}
	}

	// Route-template and query-string params come from each endpoint itself.
	for i := range occ {
		o := &occ[i]
		seenRoute := map[string]bool{}
		for _, m := range contractRouteParamRe.FindAllStringSubmatch(o.path, -1) {
			name := contractFirstNonEmpty(m[1], m[2], m[3])
			if name == "" || seenRoute[name] {
				continue
			}
			seenRoute[name] = true
			addEndpointParam(o, name, "route_template", o.line, 0.6)
			addHidden(o, name, "route_template", classifyContractParam(name), o.line, 0.6)
		}
		if parsed, err := url.Parse(o.endpoint); err == nil {
			for name := range parsed.Query() {
				if !isParamName(name) {
					continue
				}
				addEndpointParam(o, name, "query_string", o.line, 0.5)
				addHidden(o, name, "query_string", classifyContractParam(name), o.line, 0.5)
			}
		}
	}

	// 4. Client auth flags bound to the nearest endpoint.
	seenAuth := map[string]bool{}
	addAuth := func(loc []int, flag, value string) {
		line := lines.lineAt(loc[0])
		o := nearestEndpoint(occ, loc[0], line)
		if o == nil {
			return
		}
		key := o.endpoint + "|" + o.method + "|" + flag + "|" + value
		if seenAuth[key] {
			return
		}
		seenAuth[key] = true
		out.AuthEndpoints = append(out.AuthEndpoints, ContractAuthEndpoint{
			Endpoint: o.endpoint, Method: o.method, AuthFlag: flag, AuthValue: value,
			Severity: "HIGH", SourceFile: fileURL, Line: line,
		})
	}
	for _, m := range contractAuthFalseRe.FindAllSubmatchIndex(body, -1) {
		addAuth(m, string(body[m[2]:m[3]]), string(body[m[4]:m[5]]))
	}
	for _, m := range contractAuthTrueRe.FindAllSubmatchIndex(body, -1) {
		addAuth(m, string(body[m[2]:m[3]]), string(body[m[4]:m[5]]))
	}

	// 5. GraphQL operations + persisted-query hashes/document ids.
	seenGQL := map[string]bool{}
	gqlOps := contractGraphQLOpRe.FindAllSubmatchIndex(body, -1)
	for _, m := range gqlOps {
		kind := string(body[m[2]:m[3]])
		name := string(body[m[4]:m[5]])
		line := lines.lineAt(m[0])
		hash, docID := "", ""
		lo, hi := max(0, m[0]-800), min(len(body), m[1]+800)
		if hm := contractPersistHashRe.FindSubmatch(body[lo:hi]); hm != nil {
			hash = strings.ToLower(string(hm[1]))
		}
		if dm := contractDocumentIDRe.FindSubmatch(body[lo:hi]); dm != nil {
			docID = string(dm[1])
		}
		key := kind + "|" + name + "|" + hash + "|" + docID
		if seenGQL[key] {
			continue
		}
		seenGQL[key] = true
		out.GraphQL = append(out.GraphQL, ContractGraphQLOperation{
			Name: name, Kind: kind, PersistedHash: hash, DocumentID: docID, SourceFile: fileURL, Line: line,
		})
	}
	// Persisted hashes without a nearby operation still identify an APQ call.
	for _, m := range contractPersistHashRe.FindAllSubmatchIndex(body, -1) {
		hash := strings.ToLower(string(body[m[2]:m[3]]))
		line := lines.lineAt(m[0])
		nearName, nearKind := "", ""
		for _, g := range gqlOps {
			if contractAbsInt(g[0]-m[0]) <= 800 {
				nearKind = string(body[g[2]:g[3]])
				nearName = string(body[g[4]:g[5]])
				break
			}
		}
		key := (nearKind + "|" + nearName + "|" + hash)
		if seenGQL[key] || (nearKind != "" && hash == "") {
			continue
		}
		seenGQL[key] = true
		out.GraphQL = append(out.GraphQL, ContractGraphQLOperation{
			Name: nearName, Kind: contractFirstNonEmpty(nearKind, "persisted_query"), PersistedHash: hash, SourceFile: fileURL, Line: line,
		})
	}

	// 6. Next.js server-action ids.
	seenAction := map[string]bool{}
	for _, re := range []*regexp.Regexp{contractServerRefRe, contractNextActionRe} {
		for _, m := range re.FindAllSubmatchIndex(body, -1) {
			id := strings.ToLower(string(body[m[2]:m[3]]))
			if id == "" || seenAction[id] {
				continue
			}
			seenAction[id] = true
			out.ServerActions = append(out.ServerActions, ContractServerAction{ID: id, SourceFile: fileURL, Line: lines.lineAt(m[0])})
		}
	}

	// 7. Tenant/scope headers.
	seenHdr := map[string]bool{}
	for _, m := range contractTenantHdrRe.FindAllString(string(body), -1) {
		key := strings.ToLower(m)
		if seenHdr[key] {
			continue
		}
		seenHdr[key] = true
		out.TenantHeaders = append(out.TenantHeaders, m)
	}

	// 8. Hypotheses. Plan the control before the crossing; never a finding.
	var hyps []ContractHypothesis
	addHyp := func(h ContractHypothesis) { hyps = append(hyps, h) }
	for _, p := range out.EndpointParams {
		o := nearestEndpointForEndpoint(occ, p)
		srcLine := p.Line
		if srcLine == 0 && o != nil {
			srcLine = o.line
		}
		switch p.ParamType {
		case "idor":
			class := "BOLA"
			conf := 0.72
			why := "object-reference parameter in a request/route position"
			verb := "Swap " + p.Param + " between two researcher-owned objects and keep every other input constant."
			if p.Method != "" {
				verb += " Method " + p.Method + "."
			}
			addHyp(ContractHypothesis{
				Class: class, Technique: "object-reference swap", Endpoint: p.Endpoint, Method: p.Method,
				Param: p.Param, Test: verb, Why: why, Confidence: conf, Write: p.Write,
				NeededControls: []string{
					"A_owner baseline on own object", "B_owner baseline on victim object",
					"invalid-owned-id control (A_BAD)", "anonymous control (ANON_OB)",
					"reverse control (B_OA)", "crossing (A_OB) carrying a B-attributable marker",
				},
				SourceFile: p.SourceFile, Line: srcLine,
			})
		case "reference":
			addHyp(ContractHypothesis{
				Class: "BAC", Technique: "resource-reference swap", Endpoint: p.Endpoint, Method: p.Method,
				Param: p.Param, Test: "Swap " + p.Param + " between owned resources; verify the server enforces ownership, not just route reachability.",
				Why: "slug/code/reference-style carrier can select a resource", Confidence: 0.42, Write: p.Write,
				NeededControls: []string{
					"owner baseline", "cross-owner attempt", "invalid-reference control", "anonymous control",
				},
				SourceFile: p.SourceFile, Line: srcLine,
			})
		case "privileged":
			addHyp(ContractHypothesis{
				Class: "BOPLA", Technique: "privileged-property write", Endpoint: p.Endpoint, Method: p.Method,
				Param: p.Param, Test: "Add or change only " + p.Param + " on a legitimate owned object; verify persistence and an authorization/business effect from a clean session, then restore.",
				Why:        "privileged/role/plan property names are mass-assignment and over-fetch candidates; a response echo is not persistence.",
				Confidence: 0.55, Write: p.Write,
				NeededControls: []string{
					"A_A baseline", "B_B baseline", "A_NEG invalid-field control",
					"A_B single-field probe", "clean-session re-read (AUTH_A2)", "restore and verify",
				},
				SourceFile: p.SourceFile, Line: srcLine,
			})
		case "pii":
			addHyp(ContractHypothesis{
				Class: "BOPLA", Technique: "PII property exposure/over-write", Endpoint: p.Endpoint, Method: p.Method,
				Param: p.Param, Test: "Check whether " + p.Param + " is returned to another identity or writable on a legitimate object; keep only redacted owned samples and prove the A/B boundary.",
				Why:        "PII-named property; exposure is only impact after a boundary breaks and the value is complete, non-public and B-attributable.",
				Confidence: 0.45, Write: p.Write,
				NeededControls: []string{
					"A on A", "B on B", "A negative control", "A on B", "masked/public/own value kill check",
				},
				SourceFile: p.SourceFile, Line: srcLine,
			})
		case "enum":
			addHyp(ContractHypothesis{
				Class: "BAC", Technique: "scope/enum tamper", Endpoint: p.Endpoint, Method: p.Method,
				Param: p.Param, Test: "Change " + p.Param + " to another observed scope/role/state value and compare with owner, low-role and negative controls.",
				Why:        "enum/scope property can change the resource or privilege context",
				Confidence: 0.35, Write: p.Write,
				NeededControls: []string{
					"owner baseline", "alternate-value crossing", "invalid-value negative control", "reverse control",
				},
				SourceFile: p.SourceFile, Line: srcLine,
			})
		}
	}
	for _, a := range out.AuthEndpoints {
		addHyp(ContractHypothesis{
			Class: "UNAUTH", Technique: "client-declared unauthenticated endpoint", Endpoint: a.Endpoint, Method: a.Method,
			Test:       "Call " + a.Endpoint + " without authentication and compare the response/action with the owner baseline, an anonymous control and a negative control; client auth flags only prioritize, the server must actually authorize.",
			Why:        a.AuthFlag + ":" + a.AuthValue + " is declared by the client",
			Confidence: 0.8,
			NeededControls: []string{
				"owner baseline", "anonymous request", "invalid/garbage-path control",
				"same-session negative control", "public-by-design check",
			},
			SourceFile: a.SourceFile, Line: a.Line,
		})
	}
	// URL sinks: request-object/query fields and sink-shaped endpoints.
	seenSink := map[string]bool{}
	addSSRF := func(o *endpointOccurrence, param, source string, line int, conf float64) {
		if o == nil || seenSink[o.endpoint+"|"+param] {
			return
		}
		seenSink[o.endpoint+"|"+param] = true
		test := "Replace " + contractFirstNonEmpty(param, "the URL-bearing field") + " with a unique per-sink callback token; require an exact callback plus an internal service read/credential use."
		addHyp(ContractHypothesis{
			Class: "SSRF", Technique: "URL sink", Endpoint: o.endpoint, Method: o.method, Param: param,
			Test: test, Why: source + " URL-bearing field", Confidence: conf,
			NeededControls: []string{
				"benign baseline", "inert non-URL string control", "invalid-destination control",
				"unique per-(host,path,param) callback token", "client-side browser control",
			},
			SourceFile: fileURL, Line: line,
		})
	}
	for _, h := range out.HiddenParams {
		if h.Endpoint == "" || !ssrfSinkName(h.Param) {
			continue
		}
		o := findOccurrence(occ, h.Endpoint, h.Method)
		conf := 0.5
		switch {
		case strings.Contains(strings.ToLower(h.Param), "webhook"), strings.Contains(strings.ToLower(h.Param), "callback"),
			strings.Contains(strings.ToLower(h.Param), "proxy"), strings.Contains(strings.ToLower(h.Param), "import"),
			strings.Contains(strings.ToLower(h.Param), "fetch"), strings.Contains(strings.ToLower(h.Param), "preview"):
			conf = 0.5
		default:
			conf = 0.38
		}
		addSSRF(o, h.Param, h.Source, h.Line, conf)
	}
	for i := range occ {
		o := &occ[i]
		lp := strings.ToLower(o.path)
		if strings.Contains(lp, "/webhook") || strings.Contains(lp, "/callback") || strings.Contains(lp, "/proxy") ||
			strings.Contains(lp, "/import") || strings.Contains(lp, "/preview") || strings.Contains(lp, "/fetch") {
			addSSRF(o, "", "sink-shaped endpoint path", o.line, 0.42)
		}
	}

	out.Hypotheses = finalizeHypotheses(hyps)
	out.EndpointParams = capEndpointParams(out.EndpointParams)
	out.AuthEndpoints = capAuthEndpoints(out.AuthEndpoints)
	out.HiddenParams = capHiddenParams(out.HiddenParams)
	out.GraphQL = capGraphQL(out.GraphQL)
	out.ServerActions = capServerActions(out.ServerActions)
	out.TenantHeaders = capStrings(out.TenantHeaders, maxContractTenantHeaders)
	return out
}

// mergeContracts appends non-duplicate bindings from src and re-finalizes.
func mergeContracts(dst *ContractReport, src ContractReport) {
	dst.HTTPCalls = append(dst.HTTPCalls, src.HTTPCalls...)
	dst.EndpointParams = append(dst.EndpointParams, src.EndpointParams...)
	dst.AuthEndpoints = append(dst.AuthEndpoints, src.AuthEndpoints...)
	dst.HiddenParams = append(dst.HiddenParams, src.HiddenParams...)
	dst.GraphQL = append(dst.GraphQL, src.GraphQL...)
	dst.ServerActions = append(dst.ServerActions, src.ServerActions...)
	dst.TenantHeaders = append(dst.TenantHeaders, src.TenantHeaders...)
	dst.Hypotheses = append(dst.Hypotheses, src.Hypotheses...)
}

// normalizeContracts dedupes merged source-map contributions and applies caps.
func normalizeContracts(c *ContractReport) {
	if c == nil {
		return
	}
	seen := map[string]bool{}
	calls := c.HTTPCalls[:0]
	for _, x := range c.HTTPCalls {
		key := x.Endpoint + "|" + x.Method + "|" + x.SourceFile
		if seen[key] {
			continue
		}
		seen[key] = true
		calls = append(calls, x)
	}
	c.HTTPCalls = capCalls(calls)
	seen = map[string]bool{}
	eps := c.EndpointParams[:0]
	for _, x := range c.EndpointParams {
		key := x.Endpoint + "|" + x.Method + "|" + x.Param + "|" + x.ParamType + "|" + x.SourceFile
		if seen[key] {
			continue
		}
		seen[key] = true
		eps = append(eps, x)
	}
	c.EndpointParams = capEndpointParams(eps)
	seen = map[string]bool{}
	auths := c.AuthEndpoints[:0]
	for _, x := range c.AuthEndpoints {
		key := x.Endpoint + "|" + x.Method + "|" + x.AuthFlag + "|" + x.AuthValue + "|" + x.SourceFile
		if seen[key] {
			continue
		}
		seen[key] = true
		auths = append(auths, x)
	}
	c.AuthEndpoints = capAuthEndpoints(auths)
	seen = map[string]bool{}
	hidden := c.HiddenParams[:0]
	for _, x := range c.HiddenParams {
		key := x.Endpoint + "|" + x.Param + "|" + x.Source + "|" + x.SourceFile
		if seen[key] {
			continue
		}
		seen[key] = true
		hidden = append(hidden, x)
	}
	c.HiddenParams = capHiddenParams(hidden)
	seen = map[string]bool{}
	gql := c.GraphQL[:0]
	for _, x := range c.GraphQL {
		key := x.Kind + "|" + x.Name + "|" + x.PersistedHash + "|" + x.DocumentID + "|" + x.SourceFile
		if seen[key] {
			continue
		}
		seen[key] = true
		gql = append(gql, x)
	}
	c.GraphQL = capGraphQL(gql)
	seen = map[string]bool{}
	acts := c.ServerActions[:0]
	for _, x := range c.ServerActions {
		key := x.ID + "|" + x.SourceFile
		if seen[key] {
			continue
		}
		seen[key] = true
		acts = append(acts, x)
	}
	c.ServerActions = capServerActions(acts)
	seen = map[string]bool{}
	hdr := c.TenantHeaders[:0]
	for _, x := range c.TenantHeaders {
		key := strings.ToLower(x)
		if seen[key] {
			continue
		}
		seen[key] = true
		hdr = append(hdr, x)
	}
	c.TenantHeaders = capStrings(hdr, maxContractTenantHeaders)
	c.Hypotheses = finalizeHypotheses(c.Hypotheses)
}

func finalizeHypotheses(in []ContractHypothesis) []ContractHypothesis {
	seen := map[string]bool{}
	out := make([]ContractHypothesis, 0, len(in))
	for _, h := range in {
		if h.ID == "" {
			h.ID = hypothesisID(h)
		}
		if seen[h.ID] {
			continue
		}
		seen[h.ID] = true
		out = append(out, h)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		if hypothesisRank(out[i].Class) != hypothesisRank(out[j].Class) {
			return hypothesisRank(out[i].Class) < hypothesisRank(out[j].Class)
		}
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		return out[i].Param < out[j].Param
	})
	if len(out) > maxContractHypotheses {
		out = out[:maxContractHypotheses]
	}
	return out
}

func hypothesisID(h ContractHypothesis) string {
	sum := sha256.Sum256([]byte(h.Class + "|" + h.Technique + "|" + h.Method + "|" + h.Endpoint + "|" + h.Param))
	return "hyp_" + hex.EncodeToString(sum[:6])
}

func hypothesisRank(class string) int {
	switch class {
	case "UNAUTH":
		return 0
	case "BOLA":
		return 1
	case "BAC":
		return 2
	case "BOPLA":
		return 3
	case "SSRF":
		return 4
	}
	return 9
}

func scanEndpointOccurrences(body []byte, fileURL string, resolver referenceResolver, filter *hostFilter) []endpointOccurrence {
	var out []endpointOccurrence
	for _, lit := range scanStringLiterals(body) {
		raw := strings.TrimSpace(lit.value)
		if len(raw) < 2 || len(raw) > 300 || strings.ContainsAny(raw, " \t\r\n<>\"'\\") {
			continue
		}
		if strings.HasPrefix(raw, "//") {
			continue
		}
		ep, path, ok := resolveContractEndpoint(raw, resolver, filter)
		if !ok || ep == "" || path == "" {
			continue
		}
		method := inferContractMethod(body, lit.start, lit.end)
		api := looksLikeContractAPIPath(path) || method != "" || contractNearCallRe.MatchString(contractSlice(body, lit.start, 180))
		if !api {
			continue
		}
		if contractAssetExtRe.MatchString(path) {
			continue
		}
		upper := strings.ToUpper(method)
		write := upper == "POST" || upper == "PUT" || upper == "PATCH" || upper == "DELETE"
		out = append(out, endpointOccurrence{
			key: upper + "|" + ep, endpoint: ep, path: path, method: upper,
			offset: lit.start, line: lit.line, write: write, api: api,
		})
	}
	return out
}

func resolveContractEndpoint(raw string, resolver referenceResolver, filter *hostFilter) (endpoint, path string, ok bool) {
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		kind := classifyReference(raw)
		if kind == "" {
			kind = refPath
		}
		resolved, _ := resolver.resolve(raw, kind)
		if resolved == "" {
			resolved = raw
		}
		u, err := url.Parse(resolved)
		if err != nil || u.Hostname() == "" {
			return "", "", false
		}
		if filter != nil && !filter.allows(u.Hostname()) {
			return "", "", false
		}
		red, _ := redactCandidateURL(resolved)
		u2, err := url.Parse(red)
		if err != nil {
			return "", "", false
		}
		path := u2.EscapedPath()
		if decoded, derr := url.PathUnescape(path); derr == nil {
			path = decoded
		}
		return red, path, true
	}
	if !strings.HasPrefix(raw, "/") {
		return "", "", false
	}
	resolved, _ := resolver.resolve(raw, refPath)
	if resolved != "" && strings.HasPrefix(resolved, "http") {
		u, err := url.Parse(resolved)
		if err != nil || u.Hostname() == "" {
			return "", "", false
		}
		if filter != nil && !filter.allows(u.Hostname()) {
			return "", "", false
		}
		red, _ := redactCandidateURL(resolved)
		u2, err := url.Parse(red)
		if err != nil {
			return "", "", false
		}
		path := u2.EscapedPath()
		if decoded, derr := url.PathUnescape(path); derr == nil {
			path = decoded
		}
		return red, path, true
	}
	// Unresolved relative reference: keep the raw path as its own identity,
	// still redacting any credential-bearing query values before it can reach
	// persisted metadata or tool output.
	if raw == "/" {
		return "", "", false
	}
	red, _ := redactCandidateURL(raw)
	if u2, err := url.Parse(red); err == nil && u2.Path != "" {
		path = u2.Path
		if decoded, derr := url.PathUnescape(path); derr == nil {
			path = decoded
		}
		return red, path, true
	}
	return red, red, true
}

func inferContractMethod(body []byte, start, end int) string {
	prefix := contractSlice(body, start, -140)
	if m := contractCallPrefixRe.FindStringSubmatch(prefix); m != nil {
		return strings.ToUpper(m[1])
	}
	if contractFetchRe.MatchString(prefix) {
		tail := body[end:min(len(body), end+260)]
		if m := contractMethodRe.FindSubmatch(tail); m != nil {
			return strings.ToUpper(string(m[1]))
		}
		return "GET"
	}
	// axios({method:"POST", url:"/api/..."}) style: method before the URL.
	if m := contractMethodRe.FindStringSubmatch(contractSlice(body, start, -220)); m != nil {
		return strings.ToUpper(string(m[1]))
	}
	return ""
}

func contractSlice(body []byte, pos, delta int) string {
	if delta < 0 {
		lo := pos + delta
		if lo < 0 {
			lo = 0
		}
		if lo > len(body) {
			lo = len(body)
		}
		if pos > len(body) {
			pos = len(body)
		}
		return string(body[lo:pos])
	}
	hi := pos + delta
	if hi > len(body) {
		hi = len(body)
	}
	if pos < 0 {
		pos = 0
	}
	if pos > hi {
		return ""
	}
	return string(body[pos:hi])
}

func looksLikeContractAPIPath(p string) bool {
	if p == "" || p == "/" {
		return false
	}
	lower := strings.ToLower(p)
	if contractAssetExtRe.MatchString(lower) {
		return false
	}
	if contractAPIPrefixRe.MatchString(lower) {
		return true
	}
	if strings.Contains(lower, "/api/") || strings.HasSuffix(lower, "/graphql") || strings.HasSuffix(lower, "/gql") {
		return true
	}
	return contractPlaceholderRe.MatchString(p)
}

func isParamName(name string) bool {
	if len(name) < 2 || len(name) > 60 {
		return false
	}
	// Reject generic wrapper/HTML-ish names and JS keywords that appear as
	// object keys in bundle code but are not meaningful request parameters.
	// The switch used to return true in every arm, making the filter a no-op.
	switch strings.ToLower(name) {
	case "id", "url", "uri", "type", "name", "value", "key", "data", "body", "method", "headers", "params", "query", "status", "state",
		"true", "false", "null", "undefined", "function", "return", "new", "this", "var", "let", "const",
		"if", "else", "for", "while", "switch", "case", "default", "break", "continue", "typeof", "instanceof",
		"delete", "void", "in", "of", "yield", "await", "class", "extends", "super", "import", "export", "from",
		"try", "catch", "finally", "throw", "debugger", "with", "enum":
		return false
	}
	return true
}

func classifyContractParam(name string) string {
	norm := normaliseParamName(name)
	if norm == "" || sensitiveParamName(name) {
		return ""
	}
	// id-shaped identifiers: exact id/uuid/guid or *_id suffix (userId, order_id,
	// objectId); the token test avoids the old "valid"/"provider" substring bug.
	if norm == "id" || norm == "uuid" || norm == "guid" || norm == "objectid" || norm == "object_id" ||
		strings.HasSuffix(norm, "_id") || strings.HasSuffix(norm, "_uuid") || strings.HasSuffix(norm, "_guid") {
		return "idor"
	}
	if contractPIIRe.MatchString(norm) {
		return "pii"
	}
	if contractPrivRe.MatchString(norm) {
		return "privileged"
	}
	if norm == "slug" || norm == "code" || norm == "reference" || norm == "ref" {
		return "reference"
	}
	if contractEnumRe.MatchString(norm) {
		return "enum"
	}
	return ""
}

func ssrfSinkName(name string) bool {
	if name == "" || sensitiveParamName(name) {
		return false
	}
	low := strings.ToLower(name)
	// A client-side redirect parameter is an open-redirect lead, not an SSRF
	// sink; HACKBOT's ranker explicitly excludes next/redirect/dest/return.
	for _, bad := range []string{"redirect", "next", "return", "dest", "destination"} {
		if low == bad || strings.HasPrefix(low, bad+"_") || strings.HasPrefix(low, bad+"url") || strings.HasPrefix(low, bad+"_url") {
			return false
		}
	}
	return contractURLSinkRe.MatchString(low)
}

func nearestEndpoint(occ []endpointOccurrence, offset, line int) *endpointOccurrence {
	best := -1
	bestScore := 1 << 30
	for i := range occ {
		o := &occ[i]
		if !o.api {
			continue
		}
		byteDiff := contractAbsInt(o.offset - offset)
		lineDiff := contractAbsInt(o.line - line)
		if lineDiff > 30 && byteDiff > 1200 {
			continue
		}
		score := byteDiff
		if lineDiff <= 5 {
			score -= 400
		}
		if score < bestScore {
			bestScore = score
			best = i
		}
	}
	if best < 0 {
		return nil
	}
	return &occ[best]
}

func nearestEndpointForEndpoint(occ []endpointOccurrence, p ContractEndpointParam) *endpointOccurrence {
	for i := range occ {
		if occ[i].endpoint == p.Endpoint && (p.Method == "" || occ[i].method == p.Method) {
			return &occ[i]
		}
	}
	return nil
}

func findOccurrence(occ []endpointOccurrence, endpoint, method string) *endpointOccurrence {
	for i := range occ {
		if occ[i].endpoint == endpoint && (method == "" || occ[i].method == method) {
			return &occ[i]
		}
	}
	return nil
}

func contractObjectEnd(body []byte, open int) int {
	if open < 0 || open >= len(body) || body[open] != '{' {
		return -1
	}
	depth := 0
	for i := open; i < len(body) && i-open <= 1500; i++ {
		switch body[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func capCalls(in []ContractHTTPCall) []ContractHTTPCall {
	out := make([]ContractHTTPCall, 0, len(in))
	seen := map[string]bool{}
	for _, x := range in {
		key := x.Method + "|" + x.Endpoint + "|" + x.SourceFile
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, x)
	}
	if len(out) > maxContractEndpoints {
		out = out[:maxContractEndpoints]
	}
	return out
}

func capEndpointParams(in []ContractEndpointParam) []ContractEndpointParam {
	out := make([]ContractEndpointParam, 0, len(in))
	seen := map[string]bool{}
	for _, x := range in {
		key := x.Endpoint + "|" + x.Method + "|" + x.Param + "|" + x.ParamType + "|" + x.SourceFile
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, x)
	}
	if len(out) > maxContractParams {
		out = out[:maxContractParams]
	}
	return out
}

func capAuthEndpoints(in []ContractAuthEndpoint) []ContractAuthEndpoint {
	out := make([]ContractAuthEndpoint, 0, len(in))
	seen := map[string]bool{}
	for _, x := range in {
		key := x.Endpoint + "|" + x.Method + "|" + x.AuthFlag + "|" + x.AuthValue + "|" + x.SourceFile
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, x)
	}
	if len(out) > maxContractAuthEndpoints {
		out = out[:maxContractAuthEndpoints]
	}
	return out
}

func capHiddenParams(in []ContractHiddenParam) []ContractHiddenParam {
	out := make([]ContractHiddenParam, 0, len(in))
	seen := map[string]bool{}
	for _, x := range in {
		key := x.Endpoint + "|" + x.Param + "|" + x.Source + "|" + x.SourceFile
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, x)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		return out[i].Param < out[j].Param
	})
	if len(out) > maxContractHiddenParams {
		out = out[:maxContractHiddenParams]
	}
	return out
}

func capGraphQL(in []ContractGraphQLOperation) []ContractGraphQLOperation {
	seen := map[string]bool{}
	out := make([]ContractGraphQLOperation, 0, len(in))
	for _, x := range in {
		key := x.Kind + "|" + x.Name + "|" + x.PersistedHash + "|" + x.DocumentID + "|" + x.SourceFile
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, x)
	}
	if len(out) > maxContractGraphQL {
		out = out[:maxContractGraphQL]
	}
	return out
}

func capServerActions(in []ContractServerAction) []ContractServerAction {
	seen := map[string]bool{}
	out := make([]ContractServerAction, 0, len(in))
	for _, x := range in {
		key := x.ID + "|" + x.SourceFile
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, x)
	}
	if len(out) > maxContractServerActions {
		out = out[:maxContractServerActions]
	}
	return out
}

func capStrings(in []string, capN int) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, x := range in {
		key := strings.ToLower(x)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, x)
	}
	if len(out) > capN {
		out = out[:capN]
	}
	return out
}

func contractFirstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func contractAbsInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// contractCounts returns the count map merged into Record.Counts.
func contractCounts(c ContractReport) map[string]int {
	return map[string]int{
		"http_calls":      len(c.HTTPCalls),
		"endpoint_params": len(c.EndpointParams),
		"auth_endpoints":  len(c.AuthEndpoints),
		"hidden_params":   len(c.HiddenParams),
		"graphql_ops":     len(c.GraphQL),
		"server_actions":  len(c.ServerActions),
		"hypotheses":      len(c.Hypotheses),
	}
}
