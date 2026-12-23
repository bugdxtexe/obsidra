package server

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"regexp"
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
// bodies. Anything else is unverified, blocked or not_assessed, with a note.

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
	head      string // whitespace-normalized response status line + headers
	text      string // whitespace-normalized text (only when !nonText)
	truncated bool   // body was longer than verificationReadCap
	nonText   bool   // binary or non-UTF-8 content: never claimed as a match
}

// normalizeEvidenceText trims and collapses every run of whitespace to one space.
// Case is kept.
func normalizeEvidenceText(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// decodeEvidenceBody undoes the HTTP Content-Encoding declared in respHead on a
// captured response body, returning at most limit decoded bytes. Only identity
// and one layer of gzip or deflate are handled. Any other coding, a stacked
// coding or a stream that does not decode is an error: the raw bytes are never
// returned in place of a failed decode.
func decodeEvidenceBody(respHead string, raw []byte, limit int) (out []byte, truncated bool, err error) {
	coding := ""
	for _, line := range strings.Split(respHead, "\n") {
		name, value, ok := strings.Cut(line, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "Content-Encoding") {
			continue
		}
		for _, v := range strings.Split(value, ",") {
			switch v = strings.ToLower(strings.TrimSpace(v)); v {
			case "", "identity":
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
	if coding == "" || len(raw) == 0 {
		return raw, false, nil
	}
	var zr io.Reader
	switch {
	case coding == "gzip":
		zr, err = gzip.NewReader(bytes.NewReader(raw))
	case coding == "br":
		zr = brotli.NewReader(bytes.NewReader(raw))
	case coding == "zstd":
		dec, zerr := zstd.NewReader(bytes.NewReader(raw))
		if zerr != nil {
			err = zerr
		} else {
			defer dec.Close()
			zr = dec
		}
	case len(raw) >= 2 && raw[0]&0x0f == 8 && raw[0]>>4 <= 7 && (uint(raw[0])<<8|uint(raw[1]))%31 == 0:
		// HTTP "deflate" is the zlib format (RFC 9110); some servers send a bare
		// deflate stream instead, told apart by the zlib header.
		zr, err = zlib.NewReader(bytes.NewReader(raw))
	default:
		zr = flate.NewReader(bytes.NewReader(raw))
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
// evidence store (same bytes the UI shows), capped at verificationReadCap, and
// decodes its Content-Encoding under the same cap.
func readBoundResponse(store *evidence.Store, snap db.TrafficEvidenceSnapshot) (boundBody, error) {
	f, _, err := store.OpenBody(snap, "response")
	if err != nil {
		return boundBody{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, verificationReadCap+1))
	if err != nil {
		return boundBody{}, err
	}
	var bb boundBody
	bb.head = normalizeEvidenceText(snap.RespHead)
	if len(raw) > verificationReadCap {
		bb.truncated = true
		raw = raw[:verificationReadCap]
	}
	raw, cut, err := decodeEvidenceBody(snap.RespHead, raw, verificationReadCap)
	if err != nil {
		return boundBody{}, err
	}
	if cut {
		bb.truncated = true
	}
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
		bb, err := readBoundResponse(store, b.Snapshot)
		if err != nil {
			// Fail closed: an unreadable body is never an "unverified" verdict.
			return db.VerificationNotAssessed, "evidence body unreadable: " + err.Error()
		}
		bodies = append(bodies, bb)
	}
	// A report cites the negative control (baseline) and supporting exchanges next
	// to the proof. Every bound exchange is evidence the triager may quote, so the
	// quote search covers all bindings — only the POE/negative-control gates stay
	// restricted to proof/verification roles. (Task 113 finding 346: a verbatim
	// baseline body quote was rejected as "quote not found in bound evidence"
	// because only proof-role bodies were searched.)
	quoteBodies := bodies
	if len(tr.Bindings) > len(proofs) {
		quoteBodies = make([]boundBody, 0, len(tr.Bindings))
		quoteBodies = append(quoteBodies, bodies...)
		for _, b := range tr.Bindings {
			if b.Role == "proof" || b.Role == "verification" {
				continue
			}
			bb, rerr := readBoundResponse(store, b.Snapshot)
			if rerr != nil {
				continue // an unreadable extra exchange simply cannot match
			}
			quoteBodies = append(quoteBodies, bb)
		}
	}
	for _, q := range checked {
		nq := normalizeEvidenceText(q)
		// OOB callbacks may stand in for a missing response quote only on a
		// blind claim, and only for callbacks bound to this finding by a cited
		// token or its intent start. For an ordinary finding an unrelated task
		// callback must never satisfy the quote requirement.
		if nq != "" && (quoteInBodies(nq, quoteBodies) || (blindClaim && oobHitMatchesQuote(nq, oobHits))) {
			continue
		}
		for _, bb := range bodies {
			if bb.nonText {
				return db.VerificationNotAssessed, "non-text evidence"
			}
		}
		for _, bb := range bodies {
			if bb.truncated {
				return db.VerificationNotAssessed, "quote not found within read cap of bound evidence"
			}
		}
		return db.VerificationUnverified, "quote not found in bound evidence: " + shortQuote(q)
	}
	return db.VerificationVerified, ""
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

func quoteInBodies(nq string, bodies []boundBody) bool {
	for _, bb := range bodies {
		if bb.head != "" && strings.Contains(bb.head, nq) {
			return true
		}
		if !bb.nonText && strings.Contains(bb.text, nq) {
			return true
		}
	}
	return false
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

// shortQuote returns the first verificationNoteQuoteLen runes of the trimmed
// quote, for use in a note.
func shortQuote(q string) string {
	r := []rune(strings.TrimSpace(q))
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
