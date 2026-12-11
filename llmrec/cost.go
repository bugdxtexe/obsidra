package llmrec

import (
	"sort"
	"strings"
	"sync"

	"obsidra-sdk/llm"
)

// CostSourceNoUsage marks a metering row for a call that produced no tokens at all
// (failed or aborted before inference). It carries no cost and must not be counted as
// unpriced usage, because there was nothing to price.
const CostSourceNoUsage = "no_usage"

// Rate is a model's price in USD per one million tokens.
//
// The cache-read rate is not a discount for convenience: our Usage.InputTokens INCLUDES the cached
// subsets — read and write alike (SDK semantics) — so pricing them at the input rate overcharges
// by the cached share, which in this deployment is most of the volume. Every term is charged
// separately and each cached subset is charged once, at its own rate (IN-17).
type Rate struct {
	InputPerM      float64
	OutputPerM     float64
	CacheReadPerM  float64
	CacheWritePerM float64
}

// learnedRates holds prices fetched from a provider's own catalogue (model id →
// USD per million tokens), refreshed when a profile is saved or the server starts.
// A catalogue is the authority on its own prices, so these fill the gap between the
// hand-written table above and the models that actually run here; the hand-written
// entries stay as an offline fallback for providers without a catalogue endpoint.
var (
	ratesMu       sync.RWMutex
	learnedRates  = map[string]Rate{} // provider catalogue: authority on its own route
	learnedSource = "catalogue"
	feedRates     = map[string]Rate{} // external daily price feed: fills catalogue gaps
)

// SetLearnedRates replaces the price table with an unnamed estimate source.
func SetLearnedRates(rates map[string]Rate) {
	SetLearnedRatesWithSource(rates, "estimated")
}

// SetLearnedRatesWithSource replaces the price table and records where the prices
// came from ("catalogue" for a provider's own /models pricing, "feed" for an
// external daily price feed). Model prices change, so the source travels with the
// number: a bill labelled "feed as of <day>" is auditable, a pinned table is not.
func SetLearnedRatesWithSource(rates map[string]Rate, source string) {
	ratesMu.Lock()
	defer ratesMu.Unlock()
	learnedRates = rates
	if strings.TrimSpace(source) != "" {
		learnedSource = source
	}
}

// SetFeedRates installs an external daily price feed. It is a separate table from
// the provider catalogue on purpose: a provider's own catalogue is the authority on
// its route, and a feed refresh must not unprice models only the catalogue covers.
func SetFeedRates(rates map[string]Rate) {
	ratesMu.Lock()
	defer ratesMu.Unlock()
	feedRates = rates
}

// LearnedRateCount reports how many models currently carry a catalogue price, for
// startup logging: "0" means every estimate falls back to the hand-written table.
func LearnedRateCount() int {
	ratesMu.RLock()
	defer ratesMu.RUnlock()
	return len(learnedRates)
}

// rateFor resolves a model's price: the hand-written table first (it is pinned and
// offline), then the provider catalogue, then a case-insensitive catalogue match so
// an alias that differs only in case still prices.
func rateFor(model string) (Rate, string, bool) {
	ratesMu.RLock()
	defer ratesMu.RUnlock()
	if r, ok := lookupRate(learnedRates, model); ok {
		return r, learnedSource, true
	}
	if r, ok := lookupRate(feedRates, model); ok {
		return r, "feed", true
	}
	return Rate{}, "", false
}

// lookupRate resolves a model id against a price table with deterministic
// precedence (IN-17): exact match first, then case-insensitive match, then a
// single provider-prefix alias ("deepseek/x" for "x"). Within a tier the
// lexicographically first table id wins, so the answer never depends on Go
// map iteration order when several aliases could match. Aliasing stops at
// one prefix so an unrelated multi-segment id is never given another
// vendor's price.
func lookupRate(rates map[string]Rate, model string) (Rate, bool) {
	if r, ok := rates[model]; ok {
		return r, true
	}
	bare := strings.TrimPrefix(model, "~")
	var caseMatches, prefixedMatches []string
	for id := range rates {
		trimmed := strings.TrimPrefix(id, "~")
		switch {
		case strings.EqualFold(trimmed, bare):
			caseMatches = append(caseMatches, id)
		default:
			if _, ok := providerAlias(trimmed, bare); ok {
				prefixedMatches = append(prefixedMatches, id)
			} else if _, ok := providerAlias(bare, trimmed); ok {
				prefixedMatches = append(prefixedMatches, id)
			}
		}
	}
	if len(caseMatches) > 0 {
		sort.Strings(caseMatches)
		return rates[caseMatches[0]], true
	}
	if len(prefixedMatches) > 0 {
		sort.Strings(prefixedMatches)
		return rates[prefixedMatches[0]], true
	}
	return Rate{}, false
}

// providerAlias reports whether one id is the other's provider-prefixed form:
// exactly one prefix segment ("deepseek/") in front of an identical tail.
func providerAlias(prefixed, bare string) (string, bool) {
	parts := strings.Split(prefixed, "/")
	if len(parts) != 2 || parts[1] == "" {
		return "", false
	}
	if strings.EqualFold(parts[1], bare) {
		return parts[1], true
	}
	return "", false
}

// Cost derives the charge for one call and says where the number came from. A provider-reported
// cost is authoritative. Otherwise known rates produce an estimate, and anything else is unknown
// (nil) so aggregates can exclude it instead of counting it as zero.
func Cost(model string, u llm.Usage) (*float64, string) {
	// A call that produced no tokens (aborted, refused before inference, 4xx) has
	// nothing to price: saying "estimated 0.00" implies a priced call, and counting it
	// as unpriced usage implies missing money. Name the real state instead.
	if u.CostUSD == nil && u.InputTokens == 0 && u.OutputTokens == 0 &&
		u.CacheReadTokens == 0 && u.CacheWriteTokens == 0 {
		return nil, CostSourceNoUsage
	}
	if u.CostUSD != nil {
		c := *u.CostUSD
		return &c, "provider"
	}
	pricedAgainst := model
	if u.ActualModel != "" {
		pricedAgainst = u.ActualModel
	}
	rate, source, ok := rateFor(pricedAgainst)
	if !ok {
		return nil, "unknown"
	}
	cached := u.CacheReadTokens
	if cached > u.InputTokens {
		cached = u.InputTokens
	}
	// Cache-write tokens are likewise a SUBSET of InputTokens (SDK
	// semantics), so they are excluded from the miss term as well as charged
	// at the write rate — charging them at the input rate too double-charged
	// every cache creation (IN-17).
	write := u.CacheWriteTokens
	if maxWrite := u.InputTokens - cached; write > maxWrite {
		write = maxWrite
	}
	if write < 0 {
		write = 0
	}
	miss := u.InputTokens - cached - write
	cost := float64(miss)*rate.InputPerM/1e6 +
		float64(cached)*rate.CacheReadPerM/1e6 +
		float64(u.OutputTokens)*rate.OutputPerM/1e6 +
		float64(write)*rate.CacheWritePerM/1e6
	return &cost, source
}
