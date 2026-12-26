package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"obsidra/db"
	"obsidra/evidence"
	"obsidra/traffic"
)

// The impact oracle reads the exchanges a report cites and compares them with
// what the claimed vulnerability class needs, in Go, before the finding is
// recorded. It refuses a report only when every cited proof contradicts the
// claim. A claim the proofs neither show nor contradict is recorded with that
// remark as counterevidence. Reports without references, and classes it does
// not know, are left alone.

// ImpactExchange is the recorded exchange data the report-time impact oracle
// reads. Whole is false when the request or response body could not be read in
// full (missing, cut off, or beyond the read cap): an exchange that cannot be
// read in full contradicts nothing.
type ImpactExchange struct {
	ID       string
	URL      string
	Method   string
	Status   int
	ReqHead  string
	RespHead string
	ReqBody  []byte
	Body     []byte
	Whole    bool
}

// FindingExchangeReader is implemented by a FindingRecorder that can read the
// exchanges a report cites. The default adapter reads the evidence store's
// capture traffic.
type FindingExchangeReader interface {
	FindingExchange(ctx context.Context, taskID int64, trafficID string) (ImpactExchange, error)
}

type citedExchange struct {
	role string
	ImpactExchange
}

type impactVerdict struct {
	refuse string // the cited exchanges contradict the claim
	doubt  string // they do not show it
}

var (
	impactRedirectRe  = regexp.MustCompile(` open redirect(?:ion)? | unvalidated (?:url )?redirect | url redirection to untrusted | cwe 601 `)
	impactXSSRe       = regexp.MustCompile(` xss | cross site scripting | cwe 79 `)
	impactStoredXSSRe = regexp.MustCompile(` (?:stored|persistent) `)
	impactAccessRe    = regexp.MustCompile(` idor | bola | bfla | insecure direct object | broken (?:object|function) level | cwe 639 `)

	impactClientRedirectRe = regexp.MustCompile(`(?i)\blocation\b|http-equiv\s*=\s*["']?refresh|window\.open|\.navigate\b|<script`)
	impactLoginPathRe      = regexp.MustCompile(`(?i)(?:^|/)(?:log[-_]?[io]n|sign[-_]?in|sso)(?:\.[a-z0-9]+)?(?:/|$)`)
)

const (
	impactPrefix  = "Impact check: "
	impactAdvice  = " Cite the exchange that shows it (roles baseline, proof, verification), or, if the proof is not in the recorded traffic, report without traffic_refs and put it in evidence."
	impactHowPair = " An access control finding needs two exchanges on the same route: what the owner or the entitled account gets, and what the other account, or no account, gets."
)

// impactBodyCap bounds one request or response body read by the oracle.
const impactBodyCap = 4 << 20

type evidenceExchangeReader struct {
	store *evidence.Store
}

// FindingExchange reads one captured exchange through the evidence store's
// traffic capture. A missing or truncated exchange is an error or Whole=false;
// either way the oracle leaves the report alone.
func (r evidenceExchangeReader) FindingExchange(ctx context.Context, taskID int64, trafficID string) (ImpactExchange, error) {
	if r.store == nil || r.store.Traffic == nil {
		return ImpactExchange{}, errors.New("capture store unavailable")
	}
	var out ImpactExchange
	found := false
	err := r.store.Traffic.ReadEvidence(ctx, []string{trafficID}, func(e traffic.EvidenceExchange) error {
		found = true
		out = ImpactExchange{ID: e.ID, URL: e.URL, Method: e.Method, Status: e.Status, ReqHead: e.ReqHead, RespHead: e.RespHead}
		// A stream exchange's frames live in its transcript, not in the raw
		// response body; leave it unjudged rather than treat it as empty.
		if impactStreamExchange(e.ContentType) {
			return nil
		}
		if out.Status == 0 {
			out.Status = db.ResponseStatus(0, e.RespHead)
		}
		if out.Status == 0 {
			return nil
		}
		req, reqWhole, rerr := readImpactBody(e.Request, e.ReqLen)
		if rerr != nil {
			return rerr
		}
		resp, respWhole, rerr := readImpactBody(e.Response, e.RespLen)
		if rerr != nil {
			return rerr
		}
		out.ReqBody, out.Body = req, resp
		out.Whole = reqWhole && respWhole
		return nil
	})
	if err != nil {
		return ImpactExchange{}, err
	}
	if !found {
		return ImpactExchange{}, errors.New("no captured exchange with this id")
	}
	return out, nil
}

func impactStreamExchange(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	return ct == "websocket" || strings.Contains(ct, "text/event-stream")
}

func readImpactBody(r io.Reader, expectedLen int64) ([]byte, bool, error) {
	if r == nil {
		return nil, expectedLen <= 0, nil
	}
	b, err := io.ReadAll(io.LimitReader(r, impactBodyCap+1))
	if err != nil {
		return nil, false, err
	}
	if len(b) > impactBodyCap {
		return b[:impactBodyCap], false, nil
	}
	return b, true, nil
}

// impactExchangeReader resolves the reader used for the oracle: an explicit
// test seam first, a FindingRecorder that implements the reader interface
// second, and the evidence store's capture traffic otherwise.
func (t *ToolSet) impactExchangeReader() FindingExchangeReader {
	if t == nil {
		return nil
	}
	if t.findingExchangeReader != nil {
		return t.findingExchangeReader
	}
	if r, ok := t.findingRecorder.(FindingExchangeReader); ok {
		return r
	}
	if store, ok := t.findingRecorder.(*evidence.Store); ok && store != nil && store.Traffic != nil {
		return evidenceExchangeReader{store: store}
	}
	return nil
}

// SetFindingExchangeReader wires the report-time impact oracle's exchange
// reader (nil keeps the default evidence-store adapter).
func (t *ToolSet) SetFindingExchangeReader(r FindingExchangeReader) {
	t.findingExchangeReader = r
}

// checkFindingImpact runs the oracle on the references of a report.
func (t *ToolSet) checkFindingImpact(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) impactVerdict {
	reader := t.impactExchangeReader()
	judge := impactJudge(in)
	if reader == nil || judge == nil || len(refs) == 0 {
		return impactVerdict{}
	}
	cited := make([]citedExchange, 0, len(refs))
	for _, ref := range refs {
		x, err := reader.FindingExchange(ctx, t.taskID, ref.TrafficID)
		if err != nil || !x.Whole || x.Status == 0 {
			// An exchange that cannot be read in full contradicts nothing.
			return impactVerdict{}
		}
		cited = append(cited, citedExchange{role: ref.Role, ImpactExchange: x})
	}
	return judge(cited)
}

// impactJudge returns the check of the claimed class. A name that claims two
// classes, a chain for example, is not checked.
func impactJudge(in db.RecordFindingInput) func([]citedExchange) impactVerdict {
	claim := " " + strings.ReplaceAll(normalizeFingerprintToken(in.VulnClass+" "+in.Name), "_", " ") + " "
	storedXSS := impactStoredXSSRe.MatchString(claim)
	var found []func([]citedExchange) impactVerdict
	for _, c := range []struct {
		re    *regexp.Regexp
		judge func([]citedExchange) impactVerdict
	}{
		{impactRedirectRe, judgeRedirect},
		{impactXSSRe, func(cited []citedExchange) impactVerdict { return judgeXSS(cited, storedXSS) }},
		{impactAccessRe, judgeAccess},
	} {
		if c.re.MatchString(claim) {
			found = append(found, c.judge)
		}
	}
	if len(found) != 1 {
		return nil
	}
	return found[0]
}

// impactProofMask returns the exchanges cited to show the vulnerability along
// with a mask indexing into cited. A normal control exchange never proves the
// claim, and supporting exchanges stand in only when no explicit proof exists.
func impactProofMask(cited []citedExchange) ([]citedExchange, []bool) {
	hasExplicit := false
	for _, x := range cited {
		if x.role == "proof" || x.role == "verification" {
			hasExplicit = true
			break
		}
	}
	var proofs []citedExchange
	mask := make([]bool, len(cited))
	for i, x := range cited {
		if hasExplicit {
			if x.role == "proof" || x.role == "verification" {
				proofs = append(proofs, x)
				mask[i] = true
			}
		} else if x.role != "baseline" {
			proofs = append(proofs, x)
			mask[i] = true
		}
	}
	return proofs, mask
}

// impactProofs are the exchanges cited to show the vulnerability. A normal
// control exchange never does, and supporting ones only stand in for proofs
// that were not marked.
func impactProofs(cited []citedExchange) []citedExchange {
	proofs, _ := impactProofMask(cited)
	return proofs
}

func (x citedExchange) header(name string) string {
	for _, line := range strings.Split(x.RespHead, "\n") {
		n, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(n), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (x citedExchange) redirects() bool {
	return x.Status >= 300 && x.Status < 400 && x.Status != 304
}

func (x citedExchange) empty() bool { return len(bytes.TrimSpace(x.Body)) == 0 }

// leavesSite reports whether a browser that follows target from page ends on
// another host. What cannot be parsed counts as leaving: it is not judged here.
func leavesSite(page, target string) bool {
	base, err := url.Parse(page)
	if err != nil {
		return true
	}
	// Browsers read a backslash as a slash and drop tabs and line breaks.
	target = strings.NewReplacer("\\", "/", "\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(target))
	if strings.HasPrefix(target, "//") {
		target = "//" + strings.TrimLeft(target, "/")
	}
	u, err := base.Parse(target)
	if err != nil {
		return true
	}
	// javascript:, data:, https:host and the like have no host and leave too.
	return !strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), strings.TrimSuffix(base.Hostname(), "."))
}

func judgeRedirect(cited []citedExchange) impactVerdict {
	open := false
	proofs := impactProofs(cited)
	for _, x := range proofs {
		location := x.header("Location")
		switch {
		case x.redirects() && location != "" && leavesSite(x.URL, location), x.header("Refresh") != "":
			return impactVerdict{}
		case x.redirects() && location != "": // a browser does not render its body
		case impactClientRedirectRe.Match(x.Body):
			return impactVerdict{} // a redirect made by the page is not visible here
		case x.Status < 300 && !x.empty():
			open = true
		}
	}
	switch {
	case len(proofs) == 0:
		return impactVerdict{doubt: "an open redirect is claimed, and only a baseline exchange is cited."}
	case open:
		return impactVerdict{doubt: "no cited exchange redirects to another host, neither with a Location header nor in the page."}
	}
	return impactVerdict{refuse: "an open redirect is claimed, but no cited exchange answers with a redirect to another host: " + impactStatuses(proofs) + "."}
}

func judgeXSS(cited []citedExchange, stored bool) impactVerdict {
	rendered, followed := false, false
	proofs := impactProofs(cited)
	for _, x := range proofs {
		switch {
		case x.empty():
		case x.redirects() && x.header("Location") != "":
			followed = true
		default:
			rendered = true
		}
	}
	switch {
	case rendered:
		return impactVerdict{}
	case len(proofs) == 0:
		return impactVerdict{doubt: "cross-site scripting is claimed, and only a baseline exchange is cited."}
	case followed:
		return impactVerdict{doubt: "the only cited page with a body is a redirect, which a browser follows without rendering it."}
	case stored:
		return impactVerdict{doubt: "stored cross-site scripting is claimed, and every cited answer has an empty body; the page that renders the payload is not cited."}
	}
	return impactVerdict{refuse: "cross-site scripting is claimed, but every cited answer has an empty body, so no page could run the payload: " + impactStatuses(proofs) + "."}
}

func judgeAccess(cited []citedExchange) impactVerdict {
	proofs, isProof := impactProofMask(cited)
	if len(proofs) == 0 {
		return impactVerdict{doubt: "missing access control is claimed, and only a baseline exchange is cited." + impactHowPair}
	}
	denied := make([]bool, len(cited))
	refused := true
	for i, x := range cited {
		if isProof[i] {
			denied[i] = x.deniedAgainst(cited)
			refused = refused && denied[i]
		}
	}
	if refused {
		return impactVerdict{refuse: "missing access control is claimed, but the target refused every request cited as proof: " + impactStatuses(proofs) + "."}
	}
	for i, a := range cited {
		for j, b := range cited[:i] {
			if ((isProof[i] && !denied[i]) || (isProof[j] && !denied[j])) && differentialPair(a, b) {
				return impactVerdict{}
			}
		}
	}
	return impactVerdict{doubt: "the cited exchanges hold no pair to compare." + impactHowPair}
}

// deniedAgainst reports an answer that denies access without disclosing a
// non-denied counterpart's content on the same route: 401, 403, or a redirect
// to a login page.
func (x citedExchange) deniedAgainst(cited []citedExchange) bool {
	if x.redirects() {
		u, err := url.Parse(x.header("Location"))
		return err == nil && impactLoginPathRe.MatchString(u.Path) && !impactLoginPathRe.MatchString(x.path())
	}
	if x.Status != 401 && x.Status != 403 {
		return false
	}
	if x.empty() {
		return true
	}
	for _, other := range cited {
		if other.Status < 200 || other.Status >= 300 || other.empty() {
			continue
		}
		if differentialPair(x, other) && disclosesSameContent(other, x) {
			return false
		}
	}
	return true
}

func disclosesSameContent(owner, got citedExchange) bool {
	ownerBody := bytes.TrimSpace(owner.Body)
	gotBody := bytes.TrimSpace(got.Body)
	if len(ownerBody) == 0 || len(gotBody) == 0 {
		return false
	}
	if bytes.Equal(ownerBody, gotBody) {
		return true
	}
	if len(ownerBody) >= 16 && bytes.Contains(gotBody, ownerBody) {
		return true
	}
	// A denial that echoes the owner's JSON fields is not a denial of access.
	// Requiring every scalar value of the owner's object keeps a generic error
	// body from counting as disclosure.
	var ownerJSON any
	if json.Unmarshal(ownerBody, &ownerJSON) != nil {
		return false
	}
	var scalars []string
	impactJSONScalars(ownerJSON, &scalars)
	if len(scalars) == 0 {
		return false
	}
	for _, scalar := range scalars {
		if !bytes.Contains(gotBody, []byte(scalar)) {
			return false
		}
	}
	return true
}

func impactJSONScalars(v any, out *[]string) {
	switch t := v.(type) {
	case string:
		if len(t) >= 3 {
			*out = append(*out, t)
		}
	case float64:
		*out = append(*out, strconv.FormatFloat(t, 'f', -1, 64))
	case bool:
		*out = append(*out, strconv.FormatBool(t))
	case []any:
		for _, e := range t {
			impactJSONScalars(e, out)
		}
	case map[string]any:
		for _, e := range t {
			impactJSONScalars(e, out)
		}
	}
}

func (x citedExchange) path() string {
	u, err := url.Parse(x.URL)
	if err != nil {
		return ""
	}
	return u.Path
}

func impactOrigin(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	scheme, port := strings.ToLower(u.Scheme), u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[scheme]
	}
	if port == "" {
		return ""
	}
	return scheme + "://" + strings.TrimSuffix(strings.ToLower(u.Hostname()), ".") + ":" + port
}

func impactRoute(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	return db.TemplatePath(u.EscapedPath())
}

// impactCredentials extracts the credential-bearing request headers so two
// exchanges on the same URL/body can be told apart by the account that asked.
func impactCredentials(reqHead string) []string {
	var out []string
	for _, line := range strings.Split(reqHead, "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		n := strings.ToLower(strings.TrimSpace(name))
		v := strings.TrimSpace(value)
		if v == "" {
			continue
		}
		switch {
		case n == "cookie":
			for _, c := range strings.Split(v, ";") {
				if c = strings.TrimSpace(c); c != "" {
					out = append(out, "cookie="+c)
				}
			}
		case n == "authorization" || n == "proxy-authorization" ||
			strings.Contains(n, "token") || strings.Contains(n, "session") ||
			strings.Contains(n, "api-key") || strings.Contains(n, "apikey") ||
			strings.Contains(n, "credential") || strings.Contains(n, "auth"):
			out = append(out, n+"="+v)
		}
	}
	sort.Strings(out)
	return out
}

func sameImpactAccount(a, b string) bool {
	return slices.Equal(impactCredentials(a), impactCredentials(b))
}

// differentialPair reports two exchanges on one route that differ in the
// account that asks or in the object asked for.
func differentialPair(a, b citedExchange) bool {
	if impactOrigin(a.URL) == "" || impactOrigin(a.URL) != impactOrigin(b.URL) {
		return false
	}
	if impactRoute(a.URL) != impactRoute(b.URL) {
		return false
	}
	if a.URL != b.URL || !bytes.Equal(a.ReqBody, b.ReqBody) {
		return true
	}
	return !sameImpactAccount(a.ReqHead, b.ReqHead)
}

func impactStatuses(cited []citedExchange) string {
	out := make([]string, 0, len(cited))
	for _, x := range cited {
		s := x.ID + " is a " + strconv.Itoa(x.Status)
		if x.empty() {
			s += " with an empty body"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}
