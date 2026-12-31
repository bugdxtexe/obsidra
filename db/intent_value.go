package db

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// Expected-value scoring for exploration intents.
//
// The frontier used to be ordered by a priority integer the planner picked ad hoc, so a
// shiny direction could outrank one that was more likely to pay. Every class we hunt has a
// very different payout ceiling, base rate and cost, and pretending otherwise makes the
// agent spend its budget in the wrong place.
//
// Score = (expected payout for a hit) * (likelihood of a hit) / (relative cost).
//
// The priors below are deliberately explicit numbers rather than a model call: they are
// reviewable, testable and cheap, and the planner can override any of the three inputs per
// intent when it has better local information (a program's published bounty table, a
// promising authenticated surface, an expensive multi-step chain).
//
// They are priors, not measurements. The swap promised by the original comment is now wired:
// db.RefreshLearnedPriors derives the observed hit rate per class from settled intents and
// the findings they yielded, smooths it toward these numbers, and installs it with
// SetLearnedPriors. IntentValueOf uses the learned value when one exists (and says so in
// Basis), so the hand-written table stays the prior rather than the answer.

// IntentValue is the scored value of one intent.
type IntentValue struct {
	Class      string  `json:"class,omitempty"`
	PayoutUSD  float64 `json:"payout_usd"`
	Likelihood float64 `json:"likelihood"`
	Cost       float64 `json:"cost_units"`
	Score      float64 `json:"score"`
	// VOI extensions (US4, additive): deterministic information-value component.
	VOIScore            float64 `json:"voi_score"`
	DistinguishingPower float64 `json:"distinguishing_power"`
	TotalScore          float64 `json:"total_score"`
	// Basis explains where each input came from, so the number is auditable in the UI and
	// the planner can see when its own estimate was ignored.
	Basis []string `json:"basis,omitempty"`
}

// classPrior is the default payout and hit likelihood for one vulnerability class.
type classPrior struct {
	payout     float64 // expected payout if the class lands, in USD
	likelihood float64 // chance that hunting this class on a typical target yields a valid report
}

// intentClassPriors are working estimates for bounty programs, not measured rates:
//   - info-disclosure/CSRF/open-redirect are cheap to find but pay little and are often
//     out of scope as standalone findings.
//   - IDOR/auth-bypass/SSRF/SQLi are the classic high-payout classes and are common enough
//     to justify a high prior.
//   - graphql/business-logic cost more to explore and land less often, but pay well.
var intentClassPriors = map[string]classPrior{
	"idor":               {3000, 0.30},
	"ssrf":               {3500, 0.25},
	"sqli":               {3000, 0.20},
	"auth-bypass":        {4000, 0.22},
	"business-logic":     {2500, 0.15},
	"graphql":            {2000, 0.20},
	"jwt-weakness":       {2000, 0.18},
	"race-condition":     {1800, 0.10},
	"path-traversal":     {1500, 0.15},
	"subdomain-takeover": {1200, 0.12},
	"xss":                {1200, 0.30},
	"info-disclosure":    {600, 0.40},
	"open-redirect":      {400, 0.25},
	"csrf":               {400, 0.15},
	// The high-payout classes that used to fall through to defaultPrior (score 100 vs
	// 600-900), which mechanically banned them from the top of the frontier: workers
	// claim by ev_score DESC, so a class without a prior was never claimed first.
	"command-injection":            {4500, 0.15},
	"ssti":                         {3500, 0.10},
	"request-smuggling":            {4000, 0.08},
	"account-takeover":             {4500, 0.18},
	"privilege-escalation":         {4000, 0.20},
	"file-upload":                  {3000, 0.18},
	"mass-assignment":              {2500, 0.20},
	"oauth-oidc":                   {3000, 0.18},
	"deserialization":              {3000, 0.08},
	"xxe":                          {2500, 0.10},
	"nosql":                        {2500, 0.12},
	"prototype-pollution":          {2000, 0.10},
	"cache-poisoning":              {2000, 0.10},
	"secret-exposure":              {1500, 0.30},
	"cors":                         {1200, 0.15},
	"host-header-injection":        {1000, 0.15},
	"network-service-exposure":     {1000, 0.10},
	"mtls-certificate-auth":        {2000, 0.10},
	"user-enumeration":             {400, 0.30},
	"insufficient-anti-automation": {800, 0.25},
	"captcha-bypass":               {800, 0.25},
	// Modern / cross-domain high-payout classes so novel surfaces compete fairly.
	"bfla":                   {3500, 0.22},
	"payment-bypass":         {4000, 0.16},
	"tenant-isolation":       {4500, 0.18},
	"saml":                   {3500, 0.15},
	"scim":                   {3000, 0.15},
	"websocket":              {2000, 0.15},
	"grpc":                   {2500, 0.15},
	"prompt-injection":       {3000, 0.18},
	"postmessage":            {2000, 0.18},
	"webhook-bypass":         {2500, 0.16},
	"mobile-deeplink":        {2500, 0.16},
	"cryptographic-weakness": {3000, 0.12},
	"ci-cd":                  {4000, 0.12},
}

// defaultPrior is a fair, neutral prior for novel/unlisted vulnerability classes
// so emerging bug classes (custom business logic, protocol quirks, new stacks)
// compete on the frontier via grounded/priority/payout signals rather than being
// starved below classic classes.
var defaultPrior = classPrior{2200, 0.16}

// lowYieldIntentClasses are classes that are cheap to test but usually pay
// little as standalone findings and often end as duplicates/primitives. The
// harness still allows them, but caps their breadth so impact-bearing classes
// and depth escalation get the budget first.
var lowYieldIntentClasses = map[string]bool{
	"open-redirect":                true,
	"cors":                         true,
	"csrf":                         true,
	"info-disclosure":              true,
	"user-enumeration":             true,
	"insufficient-anti-automation": true,
	"captcha-bypass":               true,
	"host-header-injection":        true,
}

// IsLowYieldIntentClass reports whether class is a low-yield breadth class.
func IsLowYieldIntentClass(class string) bool {
	return lowYieldIntentClasses[NormalizeIntentClass(class)]
}

// IntentClassYieldTier classifies a class as "low_yield" or "impact_bearing"
// for worklist ranking and planner dispatch caps.
func IntentClassYieldTier(class string) string {
	if IsLowYieldIntentClass(class) {
		return "low_yield"
	}
	return "impact_bearing"
}

// IntentValueInput is what the planner (or the store) can supply per intent.
type IntentValueInput struct {
	Class      string
	PayoutUSD  float64 // >0 overrides the class prior
	Likelihood float64 // 0 < x <= 1 overrides the class prior
	Cost       float64 // >0 relative effort; default 1
	// Grounded marks an intent anchored on confirmed evidence (a fact or finding) rather
	// than a guess from the goal; grounded directions are likelier to land.
	Grounded bool
	// VOI is the optional structured experiment information-value input. Nil
	// (legacy/unstructured intents) keeps VOI and distinguishing power at 0 so
	// legacy EV-only ordering is unchanged.
	VOI *VOIInput
}

// VOIInput drives the deterministic value-of-information component. Uncertainty
// is in [0,1] (default 0.5 when absent). UncertaintyPresent distinguishes an
// explicit zero from an omitted value, so certainty is not silently inflated to
// the 0.5 prior. CompetingHypotheses is the number of competing hypotheses this
// experiment distinguishes.
type VOIInput struct {
	ValueEstimateUSD    float64
	Uncertainty         float64
	UncertaintyPresent  bool
	CompetingHypotheses int
}

const (
	voiMaxDistinguishingHypotheses = 8
	voiDefaultUncertainty          = 0.5
)

// DistinguishingPower maps the number of competing hypotheses to a normalized
// entropy-based value in [0,1]: log2(1+n) / log2(1+maxHypotheses). n<=0 -> 0.
func DistinguishingPower(competing int) float64 {
	if competing <= 0 {
		return 0
	}
	dp := math.Log2(1+float64(competing)) / math.Log2(1+float64(voiMaxDistinguishingHypotheses))
	if dp > 1 {
		dp = 1
	}
	return math.Round(dp*10000) / 10000
}

// applyVOI computes the deterministic VOI term: value * uncertainty *
// distinguishing_power / cost. TotalScore = EV + VOI.
func (v *IntentValue) applyVOI(voi *VOIInput) {
	if voi == nil {
		v.DistinguishingPower = 0
		v.VOIScore = 0
		v.TotalScore = v.Score
		return
	}
	unc := voi.Uncertainty
	if unc <= 0 {
		if voi.UncertaintyPresent {
			unc = 0
		} else {
			unc = voiDefaultUncertainty
		}
	}
	if unc > 1 {
		unc = 1
	}
	dpRaw := 0.0
	if voi.CompetingHypotheses > 0 {
		dpRaw = math.Log2(1+float64(voi.CompetingHypotheses)) / math.Log2(1+float64(voiMaxDistinguishingHypotheses))
		if dpRaw > 1 {
			dpRaw = 1
		}
	}
	v.DistinguishingPower = math.Round(dpRaw*10000) / 10000
	value := voi.ValueEstimateUSD
	if value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
		value = 0
	}
	cost := v.Cost
	if cost <= 0 {
		cost = 1
	}
	// F10: cap/validate before rounding so finite-but-huge inputs cannot overflow
	// to +Inf in rendered ev/total score.
	if value > 1e9 {
		value = 1e9
	}
	raw := value * unc * dpRaw / cost
	if math.IsNaN(raw) || math.IsInf(raw, 0) || raw < 0 || raw > 1e12 {
		raw = 0
	}
	v.VOIScore = math.Round(raw*100) / 100
	if math.IsNaN(v.VOIScore) || math.IsInf(v.VOIScore, 0) || v.VOIScore > 1e12 {
		v.VOIScore = 0
	}
	if math.IsNaN(v.Score) || math.IsInf(v.Score, 0) || v.Score < 0 || v.Score > 1e12 {
		v.Score = 0
	}
	v.TotalScore = math.Round((v.Score+v.VOIScore)*100) / 100
	if math.IsNaN(v.TotalScore) || math.IsInf(v.TotalScore, 0) {
		v.TotalScore = 0
	}
	if v.VOIScore > 0 {
		v.Basis = append(v.Basis, fmt.Sprintf("VOI: value %.2f x uncertainty %.2f x distinguishing_power %.4f / cost %.2f = %.2f", value, unc, dpRaw, cost, v.VOIScore))
	}
}

// groundedLikelihoodBoost multiplies the likelihood of an intent that is anchored on
// confirmed evidence. Keeping it modest matters: it should break ties toward evidence-backed
// work without letting one anchored guess outrank an entire high-payout class.
const groundedLikelihoodBoost = 1.3

// maxLikelihood caps overrides so a single optimistic intent cannot dominate the frontier.
const maxLikelihood = 0.95

// IntentValueOf scores one intent. It never returns a zero score for a valid intent: a
// direction with unknown class still lands on the default prior, so the score stays
// comparable and the planner can see it was not special-cased.
func IntentValueOf(in IntentValueInput) IntentValue {
	v := IntentValue{Class: strings.ToLower(strings.TrimSpace(in.Class)), Cost: 1}
	prior, known, learned := priorFor(v.Class)
	switch {
	case learned:
		// Prior learned from this install's own settled intents; the base prior remains in
		// the report for comparison so a drift can be audited rather than guessed at.
		v.Basis = append(v.Basis, fmt.Sprintf("learned prior for %s (observed outcomes)", v.Class))
	case !known || v.Class == "":
		prior = defaultPrior
		if v.Class == "" {
			v.Basis = append(v.Basis, "no class named: default prior")
		} else {
			v.Basis = append(v.Basis, fmt.Sprintf("class %q has no prior: default prior", v.Class))
		}
	default:
		v.Basis = append(v.Basis, fmt.Sprintf("class prior for %s", v.Class))
	}

	v.PayoutUSD = prior.payout
	if in.PayoutUSD > 0 {
		v.PayoutUSD = in.PayoutUSD
		v.Basis = append(v.Basis, "payout supplied by the planner")
	}
	v.Likelihood = prior.likelihood
	if in.Likelihood > 0 {
		v.Likelihood = math.Min(in.Likelihood, maxLikelihood)
		v.Basis = append(v.Basis, "likelihood supplied by the planner")
	}
	if in.Grounded {
		v.Likelihood = math.Min(v.Likelihood*groundedLikelihoodBoost, maxLikelihood)
		v.Basis = append(v.Basis, "anchored on confirmed evidence")
	}
	if in.Cost > 0 {
		v.Cost = in.Cost
		v.Basis = append(v.Basis, "cost supplied by the planner")
	}
	v.Score = math.Round((v.PayoutUSD*v.Likelihood/v.Cost)*100) / 100
	if math.IsNaN(v.Score) || math.IsInf(v.Score, 0) || v.Score < 0 || v.Score > 1e12 {
		v.Score = 0
	}
	v.applyVOI(in.VOI)
	return v
}

// IntentValueFromPayload extracts the optional scoring inputs a planner may put on an
// intent payload. Unknown or malformed values are ignored (the prior applies) rather than
// failing the write: a bad estimate must never block an exploration direction.
func IntentValueFromPayload(payload map[string]any) IntentValueInput {
	in := IntentValueInput{}
	if s, ok := payload["vuln_class"].(string); ok {
		in.Class = s
	}
	in.PayoutUSD = numberFromPayload(payload, "expected_payout_usd")
	in.Likelihood = numberFromPayload(payload, "likelihood")
	in.Cost = numberFromPayload(payload, "cost_units")
	if b, ok := payload["grounded"].(bool); ok {
		in.Grounded = b
	}
	if exp, present, err := ParseExperimentPayload(payload); err == nil && present && exp != nil {
		unc := 0.5
		uncPresent := false
		if rawVoi, ok := payload["experiment"].(map[string]any); ok {
			if u, ok := numberFromMap(rawVoi, "uncertainty"); ok {
				unc = u
				uncPresent = true
			}
		}
		in.VOI = &VOIInput{ValueEstimateUSD: exp.ValueEstimateUSD, Uncertainty: unc, UncertaintyPresent: uncPresent, CompetingHypotheses: len(exp.CompetingHypothesisIDs)}
	}
	return in
}

// numberFromPayload reads a numeric field that may arrive as float64 (decoded JSON) or an
// int literal written by a Go caller.
func numberFromPayload(payload map[string]any, key string) float64 {
	switch v := payload[key].(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case int64:
		return float64(v)
	}
	return 0
}

// KnownIntentClasses returns the classes with an EV prior, sorted, for coverage
// reporting (the planner's never-attempted list) and tests.
func KnownIntentClasses() []string {
	out := make([]string, 0, len(intentClassPriors))
	for c := range intentClassPriors {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
