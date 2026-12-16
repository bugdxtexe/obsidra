// Package jsanalysis performs deterministic static extraction over captured
// JavaScript bodies. Every body is treated as untrusted data: analysis never
// performs network requests, never unwraps or follows wrapper indirections,
// and never returns raw secret values. Output carries only pointers,
// citations, fingerprints and counts.
package jsanalysis

import "obsidra/db"

// The persisted data types are owned by the db package so the analyzer
// consumes them without creating a db -> jsanalysis -> db import cycle.
type (
	// File is the durable identity of one captured JavaScript body.
	File = db.JSFile
	// Record is one analyzer-version result for one file.
	Record = db.JSAnalysisRecord
	// Store owns file identities and analysis records.
	Store = db.JSStore
)

// AnalyzerName is the analyzer identity recorded with every analysis result.
const AnalyzerName = "jsanalysis"

// DefaultAnalyzerVersion keys results when Options.AnalyzerVersion is empty,
// so the record key (file_id, analyzer, version) stays deterministic.
const DefaultAnalyzerVersion = "v1"

// Options bound one Analyze invocation.
type Options struct {
	// BaseURL resolves relative references found in the body. When it is
	// empty or unparseable, relative references stay unresolved instead of
	// being promoted to a guessed origin.
	BaseURL string
	// AllowedHosts, when non-empty, keeps only candidates whose resolved
	// host equals an entry or is a subdomain of one (the entry
	// "example.com" keeps "sub.example.com"). References with no resolvable
	// host are kept because there is no evidence to reject them.
	AllowedHosts []string
	// AnalyzerVersion keys the resulting record; empty uses
	// DefaultAnalyzerVersion.
	AnalyzerVersion string
	// Workspace is the trusted local root for source-map recovery. A
	// source map is read only when its reference resolves inside this
	// directory without traversal or symlinks and within the size bound.
	Workspace string
}

// Candidate is one endpoint-shaped reference extracted from a body. Method is
// empty unless the body itself evidences the HTTP verb; Params are recovered
// only from literal values seen in the body.
type Candidate struct {
	URL        string           `json:"url"`
	Method     string           `json:"method"`
	Params     []map[string]any `json:"params,omitempty"`
	SourceFile string           `json:"source_file"`
	Line       int              `json:"line"`
}

// Result is the complete analysis outcome for one file. Analysis is the
// record the caller persists through JSStore.PutRecord; Warnings explain any
// degraded coverage. A file-level failure returns a non-nil error together
// with a Result whose Analysis status is "failed".
type Result struct {
	File            File
	Classification  BundleClassification
	Candidates      []Candidate
	Chunks          []string
	SecretFindings  []map[string]any
	Sinks           []map[string]any
	DependencyLeads []DependencyLead
	DataflowLeads   []DataflowLead
	Modules         []ModuleSummary
	// Contracts holds deterministic endpoint/parameter/auth-flag bindings and
	// ranked hypotheses with required negative controls (never findings).
	Contracts ContractReport
	Analysis  Record
	Warnings  []string
}
