// Package honeydetect scores how likely a service is a honeypot from the static
// features a scan already holds: protocol banner, HTTP title and body, TLS
// certificate subject and issuer. Signatures are substring matches over those
// fields, each with a public source and a 0 to 1 confidence. A match is a reason
// to look harder or spend budget elsewhere, not a verdict on its own.
//
// Signatures are embedded in the binary so detection works on any deployment; an
// operator can point an Engine at a file to override or extend the library
// without rebuilding.
package honeydetect

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

//go:embed signatures.json
var embeddedSignatures []byte

// ServiceView is the input to a signature evaluation. Fill what you have; an
// empty field simply cannot match a signature that requires it.
type ServiceView struct {
	Port        int    `json:"port,omitempty"`
	Banner      string `json:"banner,omitempty"`       // protocol banner or HTTP Server header
	Title       string `json:"title,omitempty"`        // HTTP <title>
	Body        string `json:"body,omitempty"`         // HTTP body or a snippet of it
	CertSubject string `json:"cert_subject,omitempty"` // TLS certificate subject
	CertIssuer  string `json:"cert_issuer,omitempty"`  // TLS certificate issuer
}

// MatchRule is one signature's conditions. Every listed condition must hold; a
// rule with no conditions never matches, which keeps an empty signature from
// scoring every host.
type MatchRule struct {
	Port              *int   `json:"port,omitempty"`
	BannerSubstr      string `json:"banner_substr,omitempty"`
	HTTPTitleSubstr   string `json:"http_title_substr,omitempty"`
	HTTPBodySubstr    string `json:"http_body_substr,omitempty"`
	CertSubjectSubstr string `json:"cert_subject_substr,omitempty"`
	CertIssuerSubstr  string `json:"cert_issuer_substr,omitempty"`
}

func (m MatchRule) empty() bool {
	return m.Port == nil && m.BannerSubstr == "" && m.HTTPTitleSubstr == "" &&
		m.HTTPBodySubstr == "" && m.CertSubjectSubstr == "" && m.CertIssuerSubstr == ""
}

func (m MatchRule) matches(v ServiceView) bool {
	if m.empty() {
		return false
	}
	if m.Port != nil && *m.Port != v.Port {
		return false
	}
	if m.BannerSubstr != "" && !containsFold(v.Banner, m.BannerSubstr) {
		return false
	}
	if m.HTTPTitleSubstr != "" && !containsFold(v.Title, m.HTTPTitleSubstr) {
		return false
	}
	if m.HTTPBodySubstr != "" && !containsFold(v.Body, m.HTTPBodySubstr) {
		return false
	}
	if m.CertSubjectSubstr != "" && !containsFold(v.CertSubject, m.CertSubjectSubstr) {
		return false
	}
	if m.CertIssuerSubstr != "" && !containsFold(v.CertIssuer, m.CertIssuerSubstr) {
		return false
	}
	return true
}

func containsFold(haystack, needle string) bool {
	return haystack != "" && strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}

// Signature is one honeypot fingerprint.
type Signature struct {
	Name       string    `json:"name"`
	Product    string    `json:"product"`
	Confidence float64   `json:"confidence"` // 0 to 1, the score a hit contributes
	Source     string    `json:"source"`     // public source; signatures are only added with one
	Match      MatchRule `json:"match"`
}

// Engine holds the signature set in effect. A path that does not exist, or does
// not parse, falls back to the embedded library, so Evaluate never goes blind.
type Engine struct {
	mu      sync.RWMutex
	path    string
	modTime time.Time
	sigs    []Signature
}

// NewEngine builds an engine over the signature file at path. Pass an empty path
// to use only the embedded library.
func NewEngine(path string) *Engine { return &Engine{path: path} }

func (e *Engine) signatures() []Signature {
	var modTime time.Time
	if e.path != "" {
		if fi, err := os.Stat(e.path); err == nil {
			modTime = fi.ModTime()
		}
	}
	e.mu.RLock()
	if e.sigs != nil && modTime.Equal(e.modTime) {
		sigs := e.sigs
		e.mu.RUnlock()
		return sigs
	}
	e.mu.RUnlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	sigs := parseSignatures(embeddedSignatures)
	if e.path != "" {
		if data, err := os.ReadFile(e.path); err == nil {
			if parsed := parseSignatures(data); len(parsed) > 0 {
				sigs = parsed
			} else {
				// GD-25: an empty/unparseable override must not disable
				// detection — fall back to embedded and say so.
				log.Printf("[honeydetect] signature override %s is empty or invalid; falling back to embedded library", e.path)
			}
		}
	}
	e.sigs, e.modTime = sigs, modTime
	return e.sigs
}

func parseSignatures(data []byte) []Signature {
	if len(data) == 0 {
		return nil
	}
	var file struct {
		Signatures []Signature `json:"signatures"`
	}
	if json.Unmarshal(data, &file) != nil {
		return nil
	}
	// GD-25: clamp confidence into [0,1] at load — a signature file claiming
	// 7.5 must not produce an out-of-contract score.
	for i := range file.Signatures {
		c := file.Signatures[i].Confidence
		switch {
		case !(c >= 0): // also catches NaN
			file.Signatures[i].Confidence = 0
		case c > 1:
			file.Signatures[i].Confidence = 1
		}
	}
	return file.Signatures
}

// Evaluate runs every signature against v and returns the highest confidence
// among the hits plus one evidence line per hit.
func (e *Engine) Evaluate(v ServiceView) (score float64, evidence []string) {
	for _, s := range e.signatures() {
		if s.Confidence <= 0 || !s.Match.matches(v) {
			continue
		}
		evidence = append(evidence, fmt.Sprintf("%s(%s, %.2f)", s.Name, s.Product, s.Confidence))
		if s.Confidence > score {
			score = s.Confidence
		}
	}
	if score > 1 {
		score = 1 // GD-25 belt-and-braces; parseSignatures already clamps
	}
	return score, evidence
}

var defaultEngine = NewEngine("")

// Evaluate scores one service view with the embedded library.
func Evaluate(v ServiceView) (score float64, evidence []string) { return defaultEngine.Evaluate(v) }
