package server

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"obsidra/agent"
	"obsidra/db"
	"obsidra/evidence"
)

// S1 receipt check. A finding is verified only when a proof/verification
// traffic body is bound, the agent declared POE L3 or higher, and every quote
// appears verbatim (after whitespace normalization) in one of those response
// bodies, or is made of complete header lines of one of those responses.
// Callback acknowledgements and telemetry beacons cannot corroborate execution,
// and compressed bodies are decoded as a stream up to the read cap. Anything
// else is unverified, blocked or not_assessed, with a note.

const (
	verificationMinPOE        = 3
	verificationMinQuoteRunes = 8       // shorter normalized quotes are ignored: "x7" proves nothing
	verificationReadCap       = 4 << 20 // bytes read per bound body; a quote beyond this cannot be confirmed
	verificationNoteQuoteLen  = 60
)

// oobTokenRE matches the 32-hex collaborator token minted by oob_create. The
// server verifier only credits callbacks that this finding actually cites (or,
// for a token-less blind claim, callbacks recorded after its intent started),
// mirroring the filing-time OOB gate in agent/tools_oob.go.
var oobTokenRE = regexp.MustCompile(`\b[0-9a-f]{32}\b`)

// boundBody is one bound response body, read through the evidence store and
// normalized for the substring check.
type boundBody struct {
	head      string   // whitespace-normalized response status line + headers (legacy view)
	headers   []string // recorded header lines, normalized (nil for legacy test bodies)
	status    int      // recorded response status
	reason    string   // text after the code in the recorded status line
	text      string   // whitespace-normalized text (only when !nonText)
	truncated bool     // decoded body was longer than verificationReadCap
	nonText   bool     // binary or non-UTF-8 content: never claimed as a match

	// claimOnly is a reason the response cannot corroborate execution (a
	// callback acknowledgement or telemetry beacon). outputs/restrictOutput
	// describe a mixed acknowledgement that also carries actual output: only
	// those original member fragments may corroborate a quote.
	claimOnly      string
	outputs        []string
	restrictOutput bool
}

// normalizeEvidenceText trims and collapses every run of whitespace to one space.
// Case is kept.
func normalizeEvidenceText(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// decodeEvidenceBody undoes the HTTP Content-Encoding declared in respHead on a
// captured response body, returning at most limit decoded bytes. It is the
// byte-slice wrapper around decodeEvidenceBodyStream.
func decodeEvidenceBody(respHead string, raw []byte, limit int) (out []byte, truncated bool, err error) {
	return decodeEvidenceBodyStream(respHead, bytes.NewReader(raw), limit)
}

// decodeEvidenceBodyStream undoes the HTTP Content-Encoding declared in
// respHead on a captured response body, returning at most limit decoded bytes.
// Compressed input is not limited, because a stream that is cut fails to
// decode; only the decoded output is capped. Only identity and one layer of
// gzip, deflate, br or zstd are handled. Any other coding, a stacked coding or
// a stream that does not decode is an error: the raw bytes are never returned
// in place of a failed decode.
func decodeEvidenceBodyStream(respHead string, body io.Reader, limit int) (out []byte, truncated bool, err error) {
	coding := ""
	for _, line := range strings.Split(respHead, "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "Content-Encoding") {
			continue
		}
		for _, v := range strings.Split(value, ",") {
			switch v = strings.ToLower(strings.TrimSpace(v)); v {
			case "", "identity", "none": // streaming servers send "none" to keep proxies from compressing
			case "gzip", "deflate", "br", "zstd":
				if coding != "" {
					return nil, false, fmt.Errorf("unsupported content-encoding: more than one compressed layer")
				}
				coding = v
			default:
				return nil, false, fmt.Errorf("unsupported content-encoding: %q", v)
			}
		}
	}
	br := bufio.NewReader(body)
	start, peekErr := br.Peek(2)
	if peekErr != nil && peekErr != io.EOF {
		return nil, false, peekErr
	}
	var zr io.Reader = br
	switch {
	case coding == "" || len(start) == 0: // a HEAD or 304 answer declares a coding without a body
	case coding == "gzip":
		zr, err = gzip.NewReader(br)
	case coding == "br":
		zr = brotli.NewReader(br)
	case coding == "zstd":
		dec, zerr := zstd.NewReader(br)
		if zerr != nil {
			err = zerr
		} else {
			defer dec.Close()
			zr = dec
		}
	case len(start) == 2 && start[0]&0x0f == 8 && start[0]>>4 <= 7 && (uint(start[0])<<8|uint(start[1]))%31 == 0:
		// HTTP "deflate" is the zlib format (RFC 9110); some servers send a bare
		// deflate stream instead, told apart by the zlib header.
		zr, err = zlib.NewReader(br)
	default:
		zr = flate.NewReader(br)
	}
	if err == nil {
		out, err = io.ReadAll(io.LimitReader(zr, int64(limit)+1))
	}
	if err != nil {
		return nil, false, fmt.Errorf("%s body: %w", coding, err)
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// readBoundResponse reads the response side of a bound snapshot through the
// evidence store (same bytes the UI shows) and decodes its Content-Encoding as
// a stream, up to verificationReadCap decoded bytes. Compressed input is never
// pre-truncated: a stream cut before its end fails to decode.
func readBoundResponse(store *evidence.Store, snap db.TrafficEvidenceSnapshot) (boundBody, error) {
	f, _, err := store.OpenBody(snap, "response")
	if err != nil {
		return boundBody{}, err
	}
	defer f.Close()
	raw, truncated, err := decodeEvidenceBodyStream(snap.RespHead, f, verificationReadCap)
	if err != nil {
		return boundBody{}, err
	}
	bb := boundBody{truncated: truncated, status: db.ResponseStatus(snap.Status, snap.RespHead)}
	bb.head = normalizeEvidenceText(snap.RespHead)
	lines := headLines(snap.RespHead)
	headers := make([]string, 0, len(lines))
	if len(lines) > 0 {
		if statusLineStart.MatchString(lines[0]) {
			code, reason := statusLine(lines[0])
			if bb.status == 0 {
				if n, cerr := strconv.Atoi(code); cerr == nil {
					bb.status = n
				}
			}
			bb.reason = reason
			headers = append(headers, lines[1:]...)
		} else {
			headers = append(headers, lines...)
		}
	}
	if end := slices.Index(headers, ""); end >= 0 {
		headers = headers[:end]
	}
	bb.headers = headers
	if bb.truncated {
		// The cap may cut a multi-byte rune: drop at most UTFMax-1 trailing bytes.
		for i := 0; i < utf8.UTFMax-1 && !utf8.Valid(raw) && len(raw) > 0; i++ {
			raw = raw[:len(raw)-1]
		}
	}
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		bb.nonText = true
		return bb, nil
	}
	bb.text = normalizeEvidenceText(string(raw))
	return bb, nil
}

// assessFindingVerification computes the verification state of a finding from
// its bound traffic and the quotes the agent supplied. poe is the declared POE
// level (0 when absent). It never returns "verified" unless every rule passes.
func (s *Server) assessFindingVerification(ctx context.Context, findingID int64, poe int, quotes []string) (status, note string) {
	tr, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return db.VerificationNotAssessed, "binding read error: " + err.Error()
	}
	var proofs []db.FindingTrafficBinding
	for _, b := range tr.Bindings {
		if b.Role == "proof" || b.Role == "verification" {
			proofs = append(proofs, b)
		}
	}
	finding, ferr := s.m.pg.GetFinding(findingID)
	if ferr != nil || finding == nil {
		return db.VerificationNotAssessed, "finding read error"
	}
	blindClaim, _ := agent.FindingNeedsOOBCallback(finding.VulnClass, finding.Name,
		finding.Summary+"\n"+finding.Evidence+"\n"+finding.Report)
	var oobHits []db.OOBHit
	if blindClaim {
		oobHits = s.boundOOBProofHits(ctx, finding)
	}
	if len(proofs) == 0 {
		if ok, receiptID, rerr := s.m.pg.HasPassingReceipt(ctx, findingID); rerr == nil && ok {
			return db.VerificationVerified, fmt.Sprintf("host-executed artifact receipt #%d", receiptID)
		}
		if blindClaim && len(oobHits) > 0 && poe >= verificationMinPOE && len(quotes) > 0 {
			checked := checkedQuotes(quotes)
			if len(checked) == 0 {
				return db.VerificationUnverified, "evidence quote too short"
			}
			for _, q := range checked {
				if oobHitMatchesQuote(normalizeEvidenceText(q), oobHits) {
					continue
				}
				return db.VerificationUnverified, "quote not found in token-bound OOB callback hit: " + shortQuote(q)
			}
			return db.VerificationVerified, "verified against token-bound recorded OOB callback hit"
		}
		return db.VerificationUnverified, "no proof traffic bound and no host-executed artifact receipt"
	}
	// Access-control claims are a differential: the proof shows A reaching B's object and
	// the baseline shows the same request shape against A's own/absent object. Without the
	// negative control a cross-tenant body can be a public resource or the caller's own echo
	// (HACKBOT's lesson: crossing without a passing control). The baseline is a bound
	// traffic role, so this is checkable, not prose.
	if requiresNegativeControl(db.NormalizeIntentClass(finding.VulnClass)) {
		if !hasDistinctBaselineControl(tr.Bindings) {
			return db.VerificationUnverified, "access-control claim requires a baseline traffic binding (distinct negative control)"
		}
	}
	if poe < verificationMinPOE {
		return db.VerificationUnverified, fmt.Sprintf("POE L%d below L3", poe)
	}
	if len(quotes) == 0 {
		return db.VerificationUnverified, "no evidence quotes provided"
	}
	var checked []string
	checked = checkedQuotes(quotes)
	if len(checked) == 0 {
		return db.VerificationUnverified, "evidence quote too short"
	}
	store := s.evidenceStore()
	bodies := make([]boundBody, 0, len(proofs))
	for _, b := range proofs {
		if err := validateVerificationBinding(b); err != nil {
			return db.VerificationNotAssessed, "evidence provenance invalid: " + err.Error()
		}
		bb, err := readClassifiedResponse(store, b.Snapshot)
		if err != nil {
			// Fail closed: an unreadable body is never an "unverified" verdict.
			return db.VerificationNotAssessed, "evidence body unreadable: " + err.Error()
		}
		bodies = append(bodies, bb)
	}
	// A report cites the negative control (baseline) and supporting exchanges next
	// to the proof. Every bound exchange is evidence the triager may quote, so the
	// quote search covers all bindings — only the POE/negative-control gates stay
	// restricted to proof/verification roles. (A verbatim baseline body quote
	// was rejected as "quote not found in bound evidence" because only
	// proof-role bodies were searched.)
	quoteBodies := bodies
	if len(tr.Bindings) > len(proofs) {
		quoteBodies = make([]boundBody, 0, len(tr.Bindings))
		quoteBodies = append(quoteBodies, bodies...)
		for _, b := range tr.Bindings {
			if b.Role == "proof" || b.Role == "verification" {
				continue
			}
			bb, rerr := readClassifiedResponse(store, b.Snapshot)
			if rerr != nil {
				continue // an unreadable extra exchange simply cannot match
			}
			quoteBodies = append(quoteBodies, bb)
		}
	}
	// OOB callbacks may stand in for a missing response quote only on a blind
	// claim, and only for callbacks bound to this finding by a cited token or
	// its intent start. For an ordinary finding an unrelated task callback must
	// never satisfy the quote requirement. Every other quote goes through the
	// hardened bound-quote check (exact header lines, callback receipts and
	// telemetry beacons cannot corroborate execution).
	var remaining []string
	for _, q := range checked {
		nq := normalizeEvidenceText(q)
		if nq != "" && (quoteInBodiesRaw(q, quoteBodies) || (blindClaim && oobHitMatchesQuote(nq, oobHits))) {
			continue
		}
		remaining = append(remaining, q)
	}
	if len(remaining) == 0 {
		return db.VerificationVerified, ""
	}
	return assessBoundQuotes(remaining, quoteBodies)
}

func checkedQuotes(quotes []string) []string {
	out := make([]string, 0, len(quotes))
	for _, q := range quotes {
		if utf8.RuneCountInString(normalizeEvidenceText(q)) >= verificationMinQuoteRunes {
			out = append(out, q)
		}
	}
	return out
}

// boundOOBProofHits returns only callbacks tied to this finding. If the finding
// cites one or more collaborator tokens, only hits recorded for those tokens
// count. With no cited token, only hits received after the finding's intent
// started count; without a known intent start no hit can prove the claim.
func (s *Server) boundOOBProofHits(ctx context.Context, f *db.DBFinding) []db.OOBHit {
	if s == nil || s.m == nil || s.m.pg == nil || f == nil || f.TaskID == nil || *f.TaskID <= 0 {
		return nil
	}
	text := strings.ToLower(strings.Join([]string{f.Summary, f.Evidence, f.Report}, "\n"))
	cited := oobTokenRE.FindAllString(text, 8)
	seen := map[string]bool{}
	var out []db.OOBHit
	for _, tok := range cited {
		if seen[tok] {
			continue
		}
		seen[tok] = true
		hits, err := s.m.pg.ListOOBHits(ctx, *f.TaskID, tok, 0, 1)
		if err != nil {
			return nil
		}
		out = append(out, hits...)
	}
	if len(cited) > 0 {
		return out
	}
	if f.NodeID == nil || *f.NodeID <= 0 {
		return nil
	}
	var intentStart time.Time
	if err := s.m.pg.QueryRow(`SELECT src.created_at
FROM exploration_edges e JOIN exploration_nodes src ON src.id=e.src_id
WHERE e.dst_id=$1 AND e.rel='yields' AND src.kind='intent'
ORDER BY e.id DESC LIMIT 1`, *f.NodeID).Scan(&intentStart); err != nil {
		return nil
	}
	hits, err := s.m.pg.ListOOBHits(ctx, *f.TaskID, "", 0, 50)
	if err != nil {
		return nil
	}
	for _, h := range hits {
		if h.ReceivedAt.After(intentStart) {
			out = append(out, h)
		}
	}
	return out
}

// hasBoundOOBProof reports whether a blind finding has at least one callback
// tied to the finding by cited token or intent start.
func (s *Server) hasBoundOOBProof(ctx context.Context, findingID int64) bool {
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		return false
	}
	blind, _ := agent.FindingNeedsOOBCallback(f.VulnClass, f.Name, f.Summary+"\n"+f.Evidence+"\n"+f.Report)
	return blind && len(s.boundOOBProofHits(ctx, f)) > 0
}

// quoteInBodies reports whether a quote appears in one bound response. It is
// the normalized-quote entry point kept for callers/tests; assessBoundQuotes
// passes the raw quote so multi-line header quotes keep their line boundaries.
func quoteInBodies(nq string, bodies []boundBody) bool {
	return quoteInBodiesRaw(nq, bodies)
}

// quoteInBodiesRaw reports whether one quote is corroborated by one bound
// response. Body text must appear verbatim (after whitespace normalization)
// in a response that may corroborate execution; a header quote must be made of
// complete exact recorded header lines (quoteInHead). A callback
// acknowledgement/telemetry beacon cannot corroborate a quote except through
// the original output members of a mixed acknowledgement. Header lines prove
// themselves even when the body beside them is binary or cut by the read cap.
func quoteInBodiesRaw(q string, bodies []boundBody) bool {
	nq := normalizeEvidenceText(q)
	if nq == "" {
		return false
	}
	for _, bb := range bodies {
		if bb.claimOnly == "" && quoteInHead(q, bb) {
			return true
		}
		if bb.nonText {
			continue
		}
		if bb.restrictOutput {
			if !strings.Contains(bb.text, nq) {
				continue
			}
			for _, output := range bb.outputs {
				if strings.Contains(output, nq) {
					return true
				}
			}
			continue
		}
		if bb.claimOnly != "" {
			continue
		}
		if strings.Contains(bb.text, nq) {
			return true
		}
	}
	return false
}

// assessBoundQuotes checks every quote against the bound responses. It never
// returns verified unless every quote is corroborated by a response that may
// prove execution (or, for a header, by complete recorded header lines).
func assessBoundQuotes(quotes []string, bodies []boundBody) (status, note string) {
	for _, q := range quotes {
		nq := normalizeEvidenceText(q)
		if nq == "" {
			return db.VerificationUnverified, "evidence quote is empty"
		}
		if quoteInBodiesRaw(q, bodies) {
			continue
		}
		for _, bb := range bodies {
			if !bb.truncated && !bb.nonText && bb.claimOnly != "" && (strings.Contains(bb.text, nq) || quoteInHead(q, bb)) {
				return db.VerificationUnverified, bb.claimOnly
			}
		}
		for _, bb := range bodies {
			if bb.nonText {
				return db.VerificationNotAssessed, "non-text evidence"
			}
		}
		for _, bb := range bodies {
			if bb.truncated {
				return db.VerificationNotAssessed, "evidence read incomplete: quote not found within read cap of bound evidence"
			}
		}
		return db.VerificationUnverified, "quote not found in bound evidence: " + shortQuote(q)
	}
	return db.VerificationVerified, ""
}

// validateVerificationBinding accepts only an immutable traffic snapshot whose
// binding, source record and snapshot identity still agree.
func validateVerificationBinding(b db.FindingTrafficBinding) error {
	if b.Role != "proof" && b.Role != "verification" {
		return fmt.Errorf("role %q is not proof evidence", b.Role)
	}
	if strings.TrimSpace(b.Snapshot.SourceTrafficID) == "" {
		return errors.New("traffic source is missing")
	}
	if b.SnapshotID == "" || b.Snapshot.ID == "" {
		return errors.New("traffic snapshot identity is missing")
	}
	if b.SnapshotID != b.Snapshot.ID {
		return errors.New("binding and traffic snapshot identities differ")
	}
	if got := db.TrafficSnapshotID(b.Snapshot); got != b.Snapshot.ID {
		return errors.New("traffic snapshot identity does not match its contents")
	}
	return nil
}

// readClassifiedResponse reads a bound response and classifies whether it can
// corroborate execution (callback receipts, telemetry beacons).
func readClassifiedResponse(store *evidence.Store, snap db.TrafficEvidenceSnapshot) (boundBody, error) {
	bb, err := readBoundResponse(store, snap)
	if err != nil {
		return bb, err
	}
	cl := classifyBoundBody(snap, bb)
	bb.claimOnly, bb.outputs, bb.restrictOutput = cl.note, cl.outputs, cl.restrictOutput
	return bb, nil
}

// boundClaim is how one bound response may corroborate a quote.
type boundClaim struct {
	note           string   // reason the body (or its acknowledgement part) cannot corroborate
	outputs        []string // normalized eligible JSON members when restrictOutput is set
	restrictOutput bool     // mixed acknowledgement: only output fields may corroborate
}

// responseStatus returns the captured status for a binding, falling back to
// the recorded status line when the status column is zero.
func responseStatus(b db.FindingTrafficBinding) int {
	return db.ResponseStatus(b.Snapshot.Status, b.Snapshot.RespHead)
}

// classifyBoundBody recognizes acknowledgements on an explicit callback
// endpoint and telemetry beacons wherever they are posted. Status codes and
// generic fields such as user or hostname alone are not a signal: normal
// resource creation and data disclosure can have both. A mixed callback
// response may verify from its output fields only; its acknowledgement text
// never corroborates a quote. A receipt status is a receipt even when the body
// is truncated or non-text.
func classifyBoundBody(snap db.TrafficEvidenceSnapshot, body boundBody) boundClaim {
	status := db.ResponseStatus(snap.Status, snap.RespHead)
	// A 2xx answer without readable text on a callback path leaves only header
	// lines to quote, and those are the headers of a receipt.
	if db.CallbackReceipt(snap.URL, status) || body.text == "" && status/100 == 2 && db.CallbackPath(snap.URL) {
		return boundClaim{note: "a callback acknowledgement is receipt, not execution"}
	}
	if body.nonText {
		return boundClaim{}
	}
	// A truncated body can still hold a complete JSON object when padding
	// after it is what reached the read cap. Unmarshal decides whether the
	// retained text is complete.
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(body.text), &obj) != nil || len(obj) == 0 {
		if db.CallbackPath(snap.URL) && startsJSONObject(body.text) {
			// A JSON object that does not parse is a partial one, and a
			// partial acknowledgement is still an acknowledgement: the target
			// chose this body, so its text cannot corroborate execution just
			// because the framing was cut short.
			return boundClaim{note: "callback response is an unreadable JSON object, not corroboration"}
		}
		if body.truncated && cutBeacon(body.text) {
			return boundClaim{note: "response may be a telemetry beacon, cut by the read cap"}
		}
		return boundClaim{}
	}
	if beaconObject(obj) {
		return boundClaim{note: "a callback telemetry beacon identifies the operator, not target execution"}
	}
	if !db.CallbackPath(snap.URL) || !acknowledgementObject(obj) {
		return boundClaim{}
	}
	note := "a callback acknowledgement is receipt, not execution"
	outputs := outputFieldFragments(body.text)
	if len(outputs) == 0 {
		return boundClaim{note: note}
	}
	return boundClaim{note: note, outputs: outputs, restrictOutput: true}
}

// startsJSONObject reports whether the retained evidence text opens a JSON
// object, ignoring the whitespace normalization applied to evidence.
func startsJSONObject(text string) bool {
	return strings.HasPrefix(strings.TrimLeft(text, " \t\r\n"), "{")
}

// callbackClaim reports a reason the whole response is claim-only, empty when
// the body may corroborate a quote. A mixed acknowledgement/output response is
// not claim-only: classifyBoundBody restricts it to its output fields.
func callbackClaim(snap db.TrafficEvidenceSnapshot, body boundBody) string {
	cl := classifyBoundBody(snap, body)
	if cl.restrictOutput {
		return ""
	}
	return cl.note
}

// acknowledgementObject reports whether a callback JSON object carries an
// acknowledgement signal. Generic metadata such as message or status "ok"
// alone is not one.
func acknowledgementObject(obj map[string]json.RawMessage) bool {
	for key, raw := range obj {
		switch strings.ToLower(key) {
		case "received", "accepted", "acknowledged":
			var ack bool
			if json.Unmarshal(raw, &ack) == nil && ack {
				return true
			}
		case "status":
			var ack string
			if json.Unmarshal(raw, &ack) != nil {
				continue
			}
			switch strings.ToLower(ack) {
			case "received", "accepted", "acknowledged":
				return true
			}
		}
	}
	return false
}

// ackField reports whether a callback response field is acknowledgement or
// metadata rather than output.
func ackField(key string) bool {
	switch strings.ToLower(key) {
	case "received", "accepted", "acknowledged", "status", "ok", "success",
		"message", "msg", "id", "code", "timestamp", "time":
		return true
	}
	return false
}

// outputFieldFragments returns each non-acknowledgement top-level JSON member
// with its original key and syntax. Keeping members separate prevents a quote
// from matching across a synthetic join of unrelated fields.
func outputFieldFragments(text string) []string {
	dec := json.NewDecoder(strings.NewReader(text))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return nil
	}
	var out []string
	for dec.More() {
		start := dec.InputOffset()
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil
		}
		if ackField(key) || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			continue
		}
		fragment := normalizeEvidenceText(text[start:dec.InputOffset()])
		fragment = strings.TrimLeft(fragment, "{, ")
		if fragment != "" {
			out = append(out, fragment)
		}
	}
	return out
}

// A beacon requires host, identity and workspace telemetry together plus an
// explicit command or parent-process signal. Environment fields may accompany
// a beacon but generic system information with env names alone is ordinary
// application data.
func beaconObject(obj map[string]json.RawMessage) bool {
	host, identity, location, signal := false, false, false, false
	for key := range obj {
		switch strings.ToLower(key) {
		case "host", "hostname":
			host = true
		case "user", "username":
			identity = true
		case "cwd", "pwd", "workdir":
			location = true
		case "parents", "parent", "ppid", "cmd":
			signal = true
		case "env", "env_names", "environment":
		default:
			return false
		}
	}
	return host && identity && location && signal
}

// cutBeacon reports whether text is a JSON object that ends early and has shown
// only beacon members so far, so that the unread rest may complete a beacon.
func cutBeacon(text string) bool {
	seen := map[string]json.RawMessage{"host": nil, "user": nil, "cwd": nil, "cmd": nil}
	dec := json.NewDecoder(strings.NewReader(text))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	for {
		token, err := dec.Token()
		if err == nil {
			key, ok := token.(string)
			if !ok {
				return false // the object is complete, and more than an object follows
			}
			seen[key] = nil
			var value json.RawMessage
			err = dec.Decode(&value)
		}
		if err != nil {
			return (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) && beaconObject(seen)
		}
	}
}

// headLines splits a message head, or a quote of one, into lines with
// normalized whitespace. A folded line belongs to the line that it continues.
func headLines(head string) []string {
	var out []string
	for line := range strings.SplitSeq(head, "\n") {
		text := normalizeEvidenceText(line)
		if text != "" && len(out) > 0 && out[len(out)-1] != "" && (line[0] == ' ' || line[0] == '\t') {
			out[len(out)-1] += " " + text
			continue
		}
		out = append(out, text)
	}
	return out
}

var statusLineStart = regexp.MustCompile(`^HTTP(/[0-9](\.[0-9])?)? `)

// statusLine returns what follows the protocol in the first of these lines.
func statusLine(line string) (code, reason string) {
	_, rest, _ := strings.Cut(line, " ")
	code, reason, _ = strings.Cut(rest, " ")
	return code, reason
}

func headerField(line string) (name, value string) {
	name, value, _ = strings.Cut(line, ":")
	return strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
}

// quoteInHead reports whether every line of quote is a complete header line of
// the recorded response. A part of a value is not enough: a cookie quoted
// without its HttpOnly would claim what the response does not say. The status
// line and headers that only describe the message may stand beside such a
// line, but prove nothing by themselves.
func quoteInHead(quote string, bb boundBody) bool {
	if bb.headers == nil {
		// A boundBody built directly in older tests carries only the
		// normalized head string; production reads populate headers.
		if bb.head == "" {
			return false
		}
		return strings.Contains(bb.head, normalizeEvidenceText(quote))
	}
	proven := false
	for _, line := range headLines(quote) {
		if line == "" {
			continue
		}
		if statusLineStart.MatchString(line) {
			// The proxy records no reason phrase. Its client is sent the usual
			// one, and "status code 419" for a code that has none.
			code, reason := statusLine(line)
			usual := cmp.Or(http.StatusText(bb.status), "status code "+code)
			if code != strconv.Itoa(bb.status) || reason != "" && reason != bb.reason && !strings.EqualFold(reason, usual) {
				return false
			}
			continue
		}
		name, value := headerField(line)
		if !slices.ContainsFunc(bb.headers, func(recorded string) bool {
			n, v := headerField(recorded)
			return n == name && v == value
		}) {
			return false
		}
		switch name {
		case "content-encoding", "content-length", "content-type", "transfer-encoding", "connection", "keep-alive", "date":
		default:
			proven = proven || value != ""
		}
	}
	return proven
}

// oobHitMatchesQuote reports whether a normalized quote appears in any recorded
// OOB collaborator callback hit for the task.
func oobHitMatchesQuote(nq string, hits []db.OOBHit) bool {
	if nq == "" || len(hits) == 0 {
		return false
	}
	for _, h := range hits {
		var hdrs strings.Builder
		for k, v := range h.Headers {
			hdrs.WriteString(k)
			hdrs.WriteString(": ")
			hdrs.WriteString(v)
			hdrs.WriteByte(' ')
		}
		surface := normalizeEvidenceText(strings.Join([]string{
			h.Token, h.Proto, h.Method, h.Host, h.Path, h.RemoteAddr, h.UserAgent, hdrs.String(), h.Body,
		}, " "))
		if strings.Contains(surface, nq) {
			return true
		}
	}
	return false
}

// hasDistinctBaselineControl verifies that an access-control finding has at least
// one baseline binding that is a genuine negative control: a different captured
// exchange AND a different response (status, length or content hash) from every
// bound proof/verification. Merely recording a second exchange that returns the
// same public/own-echo body is not a differential and must not verify the claim.
func hasDistinctBaselineControl(bindings []db.FindingTrafficBinding) bool {
	type evidenceExchange struct {
		id  string
		sig string
	}
	var proofs, baselines []evidenceExchange
	responseSignature := func(s db.TrafficEvidenceSnapshot) string {
		return fmt.Sprintf("%d|%d|%s", s.Status, s.RespLen, s.RespHash)
	}
	trafficID := func(b db.FindingTrafficBinding) string {
		tid := strings.TrimSpace(b.Snapshot.SourceTrafficID)
		if tid == "" {
			tid = strings.TrimSpace(b.SnapshotID)
		}
		if tid == "" {
			tid = strings.TrimSpace(b.Snapshot.ID)
		}
		return tid
	}
	for _, b := range bindings {
		tid := trafficID(b)
		ex := evidenceExchange{id: tid, sig: responseSignature(b.Snapshot)}
		switch b.Role {
		case "proof", "verification":
			proofs = append(proofs, ex)
		case "baseline":
			baselines = append(baselines, ex)
		}
	}
	if len(baselines) == 0 {
		return false
	}
	if len(proofs) == 0 {
		// No proof binding to compare against; presence alone is not a
		// differential. The verifier's access-control branch is reached only
		// after a proof exists, so returning false is the fail-closed answer.
		return false
	}
	for _, p := range proofs {
		differential := false
		for _, b := range baselines {
			if p.id == "" || b.id == "" || p.id == b.id {
				continue
			}
			if p.sig != b.sig {
				differential = true
				break
			}
		}
		if !differential {
			return false
		}
	}
	return true
}

// All text after the first cookie name goes: a script may print the header with
// quotes or as a list, and one value may hold several cookies.
var cookieValues = regexp.MustCompile(`(?is)(cookie[^=]*=).*`)

// shortQuote returns the first verificationNoteQuoteLen runes of the trimmed
// quote, for use in a note. The note is stored in clear, so it names a cookie
// without its value.
func shortQuote(q string) string {
	r := []rune(strings.TrimSpace(cookieValues.ReplaceAllString(q, "$1...")))
	if len(r) > verificationNoteQuoteLen {
		r = r[:verificationNoteQuoteLen]
	}
	return string(r)
}

// seedFindingVerificationSchema adds the S1 optional properties to the
// update_finding_report schema of existing databases. Idempotent: a property is
// added only when the stored schema lacks it, and user edits are preserved.
func (s *Server) seedFindingVerificationSchema() {
	raw, err := json.Marshal(s.toolUpdateFindingReport().InputSchema())
	if err != nil {
		log.Printf("[verification] tool schema: %v", err)
		return
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return
	}
	var properties map[string]json.RawMessage
	if err := json.Unmarshal(obj["properties"], &properties); err != nil {
		return
	}
	for _, name := range []string{"poe_level", "evidence_quotes"} {
		if len(properties[name]) == 0 {
			continue
		}
		_, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$3::jsonb,true),updated_at=now()
WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2)`, "update_finding_report", name, string(properties[name]))
		if err != nil {
			log.Printf("[verification] upgrade update_finding_report.%s: %v", name, err)
		}
	}
}

// seedFindingEvidenceSchema adds the optional counterevidence /
// confidence_rationale properties to the report_finding schema of existing
// databases (SeedTool is first-insert only, so without this the model would never
// see them). Idempotent: a property is added only when the stored schema lacks it,
// and user edits are preserved.
func (s *Server) seedFindingEvidenceSchema() {
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != "report_finding" {
			continue
		}
		raw, err := json.Marshal(seed.Schema)
		if err != nil {
			log.Printf("[evidence] report_finding schema: %v", err)
			return
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return
		}
		var properties map[string]json.RawMessage
		if err := json.Unmarshal(obj["properties"], &properties); err != nil {
			return
		}
		for _, name := range []string{"counterevidence", "confidence_rationale"} {
			if len(properties[name]) == 0 {
				continue
			}
			_, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$3::jsonb,true),updated_at=now()
WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2)`, "report_finding", name, string(properties[name]))
			if err != nil {
				log.Printf("[evidence] upgrade report_finding.%s: %v", name, err)
			}
		}
		return
	}
}

// requiresNegativeControl reports whether a class asserts a differential access boundary
// and therefore needs a baseline binding before it can verify. Besides IDOR and
// auth-bypass, tenant-isolation and BFLA make the same cross-boundary claim: a proof
// that only shows "the request succeeded" cannot rule out a public resource or the
// caller's own echo without a distinct baseline control. Class names are normalized
// by db.NormalizeIntentClass (tenant-isolation / bfla are canonical there).
func requiresNegativeControl(class string) bool {
	switch class {
	case "idor", "auth-bypass", "tenant-isolation", "bfla":
		return true
	}
	return false
}

// derivePOE computes the proof-of-exploitation level from bound evidence instead of
// trusting the caller. Before this, the triager typed poe_level=3/4 and the host accepted
// the declaration, so the agent authored the very gate that admitted its own claim.
//   - 0: no proof/verification traffic bound
//   - 3: proof or independent verification traffic exists (the quote must still match)
//   - 4: additionally a baseline/negative-control traffic is bound
func (s *Server) derivePOE(ctx context.Context, findingID int64) int {
	// A passing artifact receipt is proof for findings whose evidence is a file rather than
	// HTTP traffic; it is level 3 by itself and never higher (level 4 stays reserved for a
	// traffic differential with a baseline binding).
	receiptProof := false
	if ok, _, rerr := s.m.pg.HasPassingReceipt(ctx, findingID); rerr == nil && ok {
		receiptProof = true
	}
	tr, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil || tr == nil {
		if receiptProof {
			return 3
		}
		return 0
	}
	var proof, verification, baseline bool
	for _, b := range tr.Bindings {
		switch b.Role {
		case "proof":
			proof = true
		case "verification":
			verification = true
		}
	}
	// A baseline only earns L4 when it is a real differential, not a second
	// exchange carrying the same response as the proof.
	baseline = hasDistinctBaselineControl(tr.Bindings)
	switch {
	case (proof || verification) && baseline:
		return 4
	case proof || verification:
		return 3
	case receiptProof:
		return 3
	case s.hasBoundOOBProof(ctx, findingID):
		return 3
	default:
		return 0
	}
}
