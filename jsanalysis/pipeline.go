package jsanalysis

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"obsidra/db"
)

const sniffBytes = 8 << 10

var fileSHA256Pattern = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// Analyze performs deterministic static extraction over one captured
// JavaScript body. It reads only the supplied body and the trusted workspace
// root; it never fetches URL links or chunk references. Unresolved methods
// stay empty strings. A file-level failure (missing identity, hash mismatch,
// internal fault) returns a non-nil error together with a Result whose
// Analysis status is "failed", so the caller records the failure instead of
// a zero-coverage success.
func Analyze(file File, body []byte, opts Options) (result Result, err error) {
	version := strings.TrimSpace(opts.AnalyzerVersion)
	if version == "" {
		version = DefaultAnalyzerVersion
	}
	startedAt := time.Now().UTC()
	record := Record{
		FileID:    file.ID,
		Analyzer:  AnalyzerName,
		Version:   version,
		Status:    db.JSStatusFailed,
		StartedAt: &startedAt,
	}
	result = Result{File: file}
	warnings := []string{}
	fail := func(message string) (Result, error) {
		finished := time.Now().UTC()
		record.Status = db.JSStatusFailed
		record.Error = message
		record.FinishedAt = &finished
		record.Warnings = warnings
		record.Counts = map[string]any{"bytes": len(body), "lines": countLines(body), "candidates": 0, "chunks": 0, "secrets": 0, "sinks": 0}
		result.Analysis = record
		return result, errors.New(message)
	}
	// A panic in any stage must isolate to this file as a failed analysis
	// rather than taking down the calling pipeline.
	defer func() {
		if recovered := recover(); recovered != nil {
			result, err = fail("jsanalysis: the analyzer stopped unexpectedly on this file")
		}
	}()

	identity := strings.ToLower(strings.TrimSpace(file.SHA256))
	if !fileSHA256Pattern.MatchString(identity) {
		return fail("jsanalysis: the file content hash is missing or malformed, so the body could not be verified")
	}
	digest := sha256.Sum256(body)
	if !strings.EqualFold(hex.EncodeToString(digest[:]), identity) {
		return fail("jsanalysis: the body hash does not match the file record, so the file was not analyzed")
	}

	degraded := false
	note := func(warning string) {
		warnings = append(warnings, warning)
		degraded = true
	}
	if len(body) == 0 {
		note("The JavaScript body is empty, so there was nothing to analyze.")
	} else {
		sniff := body[:min(sniffBytes, len(body))]
		if bytes.IndexByte(sniff, 0) >= 0 {
			note("The body contains binary data, so it was treated as non-JavaScript input.")
		} else if looksLikeHTML(sniff) {
			note("The body looks like an HTML document rather than JavaScript.")
		}
	}

	resolver, baseOK := newReferenceResolver(opts.BaseURL)
	if !baseOK {
		note("The base URL could not be parsed, so relative references were left unresolved.")
	}
	filter := newHostFilter(opts.AllowedHosts)

	// Each stage is isolated: a degraded or hostile stage contributes its
	// warnings without discarding the coverage the other stages recovered.
	extraction := extractCandidates(body, file.URL, resolver, filter)
	warnings = append(warnings, extraction.warnings...)
	degraded = degraded || extraction.degraded
	if extraction.redactedSecrets > 0 {
		// Honest degradation: the candidate list is intact but some values are not,
		// because they were credentials. Saying so is the difference between
		// redaction and silent data loss.
		warnings = append(warnings, fmt.Sprintf(
			"%d credential value(s) inside candidate URLs or parameters were redacted; the raw values are not exposed in this output.",
			extraction.redactedSecrets))
		degraded = true
	}

	chunks := reconstructChunks(body, resolver)
	warnings = append(warnings, chunks.warnings...)
	degraded = degraded || chunks.degraded

	scan := scanSecretsAndSinks(body, file.URL)
	warnings = append(warnings, scan.warnings...)
	degraded = degraded || scan.degraded

	classification := ClassifyBundle(file.URL, body)
	sourceMap := analyzeSourceMap(body, opts, resolver)
	warnings = append(warnings, sourceMap.warnings...)
	degraded = degraded || sourceMap.degraded

	// Deterministic JavaScript -> API contract bindings: parameters, client auth
	// flags, verbs/CRUD, GraphQL persisted queries, server-action ids and ranked
	// hypotheses with the controls their proof needs. Vendor/WAF bundles are
	// skipped; recovered source-map sources are scanned per original file with
	// their own source label so evidence lines stay attributable.
	var contracts ContractReport
	if classification.Kind != BundleVendor && classification.Kind != BundleWAFBot {
		contracts = extractContracts(body, file.URL, resolver, filter)
		smScanned := 0
		for _, smf := range sourceMap.files {
			if smf.Vendor || strings.TrimSpace(smf.Code) == "" || smScanned >= 60 {
				continue
			}
			smScanned++
			c := extractContracts([]byte(smf.Code), file.URL+" [sourcemap] "+smf.Name, resolver, filter)
			mergeContracts(&contracts, c)
		}
		normalizeContracts(&contracts)
	}
	if len(sourceMap.content) > 0 {
		smExtract := extractCandidates(sourceMap.content, file.URL, resolver, filter)
		seenCand := make(map[string]bool, len(extraction.candidates))
		for _, c := range extraction.candidates {
			seenCand[c.Method+"|"+c.URL] = true
		}
		for _, c := range smExtract.candidates {
			key := c.Method + "|" + c.URL
			if !seenCand[key] {
				seenCand[key] = true
				extraction.candidates = append(extraction.candidates, c)
			}
		}
		// Also mine recovered unminified source-map content for secrets, postMessage
		// listeners, GraphQL mutations, gRPC services, and cloud storage buckets.
		smScan := scanSecretsAndSinks(sourceMap.content, file.URL+" [sourcemap]")
		seenSec := make(map[string]bool, len(scan.secrets))
		for _, s := range scan.secrets {
			if fp, ok := s["fingerprint"].(string); ok {
				seenSec[fp] = true
			}
		}
		for _, s := range smScan.secrets {
			if fp, ok := s["fingerprint"].(string); ok && !seenSec[fp] {
				seenSec[fp] = true
				scan.secrets = append(scan.secrets, s)
			}
		}
		seenSink := make(map[string]bool, len(scan.sinks))
		for _, sk := range scan.sinks {
			if fp, ok := sk["fingerprint"].(string); ok {
				seenSink[fp] = true
			}
		}
		for _, sk := range smScan.sinks {
			if fp, ok := sk["fingerprint"].(string); ok && !seenSink[fp] {
				seenSink[fp] = true
				scan.sinks = append(scan.sinks, sk)
			}
		}
	}

	// Dependency confusion & supply-chain mining (passive, zero network).
	depLeads := extractDependencyConfusionLeads(body, file.URL, sourceMap)

	// Beautify, unpack logical modules, and run structural dataflow analysis on
	// first-party / inline-state / source-map bundles (skipping WAF/vendor noise
	// so line-level leads and module maps stay high-signal).
	var modules []ModuleSummary
	var dataflows []DataflowLead
	beautifiedLines := countLines(body)
	if classification.IsDeepReadWorthy() && len(body) > 0 && !looksLikeHTML(body[:min(sniffBytes, len(body))]) {
		unpacked := UnpackModules(body, sourceMap.files)
		modules = SummarizeModules(unpacked)
		beautified := BeautifyJS(body)
		beautifiedLines = countLines(beautified)
		dataflows = analyzeDataflows(beautified, file.URL)
		if len(sourceMap.content) > 0 {
			smFlows := analyzeDataflows(BeautifyJS(sourceMap.content), file.URL+" [sourcemap]")
			dataflows = append(dataflows, smFlows...)
			if len(dataflows) > maxDataflowLeads {
				dataflows = dataflows[:maxDataflowLeads]
			}
		}
	}

	status := db.JSStatusAnalyzed
	if degraded {
		status = db.JSStatusDegraded
	}
	finishedAt := time.Now().UTC()
	record.Status = status
	record.Candidates = candidateMaps(extraction.candidates)
	record.Chunks = chunks.chunks
	record.SecretFindings = scan.secrets
	record.Sinks = scan.sinks
	record.Warnings = warnings
	record.Metadata = analysisMetadata(chunks.metadata, sourceMap, classification, modules, depLeads, dataflows)
	if !contracts.empty() {
		record.Metadata["contracts"] = contracts
	}
	privilegedSecrets := 0
	for _, s := range scan.secrets {
		if p, _ := s["privileged"].(bool); p {
			privilegedSecrets++
		}
	}
	record.Counts = map[string]any{
		"bytes":              len(body),
		"lines":              countLines(body),
		"beautified_lines":   beautifiedLines,
		"candidates":         len(extraction.candidates),
		"redacted_secrets":   extraction.redactedSecrets,
		"chunks":             len(chunks.chunks),
		"secrets":            len(scan.secrets),
		"privileged_secrets": privilegedSecrets,
		"sinks":              len(scan.sinks),
		"dep_leads":          len(depLeads),
		"dataflow_leads":     len(dataflows),
		"modules":            len(modules),
	}
	for key, value := range contractCounts(contracts) {
		record.Counts[key] = value
	}
	record.FinishedAt = &finishedAt

	result = Result{
		File:            file,
		Classification:  classification,
		Candidates:      extraction.candidates,
		Chunks:          chunks.chunks,
		SecretFindings:  scan.secrets,
		Sinks:           scan.sinks,
		DependencyLeads: depLeads,
		DataflowLeads:   dataflows,
		Modules:         modules,
		Contracts:       contracts,
		Analysis:        record,
		Warnings:        warnings,
	}
	return result, nil
}

// candidateMaps renders candidates into the persisted object form.
func candidateMaps(candidates []Candidate) []map[string]any {
	out := make([]map[string]any, 0, len(candidates))
	for _, candidate := range candidates {
		entry := map[string]any{
			"url":         candidate.URL,
			"method":      candidate.Method,
			"source_file": candidate.SourceFile,
			"line":        candidate.Line,
		}
		if len(candidate.Params) > 0 {
			entry["params"] = candidate.Params
		}
		out = append(out, entry)
	}
	return out
}

// analysisMetadata merges chunk provenance, source-map state, bundle
// classification, module inventory, dependency-confusion leads, and structural
// dataflow leads into the public-safe metadata object persisted with the record.
func analysisMetadata(
	chunkMetadata map[string]any,
	sourceMap sourceMapResult,
	classification BundleClassification,
	modules []ModuleSummary,
	depLeads []DependencyLead,
	dataflows []DataflowLead,
) map[string]any {
	metadata := map[string]any{}
	for key, value := range chunkMetadata {
		metadata[key] = value
	}
	metadata["classification"] = classification
	if len(modules) > 0 {
		metadata["modules"] = modules
	}
	if len(depLeads) > 0 {
		metadata["dependency_confusion"] = depLeads
	}
	if len(dataflows) > 0 {
		metadata["dataflow_leads"] = dataflows
	}
	if sourceMap.reference != "" {
		reference, url := sourceMap.reference, sourceMap.url
		if strings.HasPrefix(reference, "data:") {
			// Never persist a multi-megabyte inline base64 map twice into the
			// analysis record / js_inventory output; the recovered sources are
			// already materialized in modules.
			reference, url = "inline-data-uri", "inline-data-uri"
		}
		entry := map[string]any{
			"reference": reference,
			"url":       url,
			"recovered": sourceMap.recovered,
		}
		if len(sourceMap.sources) > 0 {
			sources := make([]any, len(sourceMap.sources))
			for i, source := range sourceMap.sources {
				sources[i] = source
			}
			entry["sources"] = sources
		}
		metadata["source_map"] = entry
	}
	return metadata
}

// looksLikeHTML is a deliberately small sniff (no net/http dependency): a
// body that opens with a document tag is treated as non-JavaScript input.
func looksLikeHTML(prefix []byte) bool {
	trimmed := bytes.TrimLeft(prefix, " \t\r\n\uFEFF")
	lower := strings.ToLower(string(trimmed[:min(len(trimmed), 256)]))
	for _, tag := range []string{"<!doctype html", "<html", "<head", "<body", "<script"} {
		if strings.HasPrefix(lower, tag) {
			return true
		}
	}
	return false
}

func countLines(body []byte) int {
	if len(body) == 0 {
		return 0
	}
	return 1 + bytes.Count(body, []byte{'\n'})
}
