package mobileanalysis

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// IN-29: a truncated entry read is surfaced in the report, not silently
// swallowed.
func TestTruncatedEntryReadSurfacedInReport(t *testing.T) {
	old := maxEntryReadBytes
	maxEntryReadBytes = 32
	t.Cleanup(func() { maxEntryReadBytes = old })

	p := buildTestZip(t, map[string][]byte{
		"AndroidManifest.xml": []byte(`<?xml version="1.0"?><manifest package="com.example.bigmanifestxxxxxxxxxxxxxxxx"/>`),
	})
	rep, err := AnalyzeArchive(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range rep.TruncatedEntries {
		if strings.Contains(e, "AndroidManifest") {
			found = true
		}
	}
	if !found {
		t.Fatalf("TruncatedEntries = %v, want AndroidManifest.xml flagged (warnings=%v)", rep.TruncatedEntries, rep.Warnings)
	}
	joined := strings.Join(rep.Warnings, "\n")
	if !strings.Contains(joined, "truncat") {
		t.Fatalf("warnings = %q, want a truncation warning", joined)
	}
}

// IN-29: readZipEntryBounded reports truncation explicitly.
func TestReadZipEntryBoundedReportsTruncation(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("a.txt")
	_, _ = w.Write([]byte(strings.Repeat("z", 100)))
	_ = zw.Close()
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	raw, truncated, err := readZipEntryBounded(zr.File[0], 10)
	if err != nil {
		t.Fatal(err)
	}
	if !truncated || len(raw) != 10 {
		t.Fatalf("raw=%d truncated=%v, want 10/true", len(raw), truncated)
	}
	raw, truncated, err = readZipEntryBounded(zr.File[0], 1000)
	if err != nil || truncated || len(raw) != 100 {
		t.Fatalf("full read: len=%d truncated=%v err=%v, want 100/false/nil", len(raw), truncated, err)
	}
}

// IN-29: an aggregate per-archive read budget bounds total bytes processed
// across all entries, not just per-entry caps.
func TestArchiveReadBudgetBoundsTotalAcrossEntries(t *testing.T) {
	old := maxTotalReadBytes
	maxTotalReadBytes = 120
	t.Cleanup(func() { maxTotalReadBytes = old })

	files := map[string][]byte{}
	for i, host := range []string{"one.example.com", "two.example.com", "three.example.com", "four.example.com"} {
		files[filepath.Base(host)+".json"] = []byte(`{"api":"https://` + host + `/v1/` + strings.Repeat("p", i*10) + `"}`)
	}
	p := buildTestZip(t, files)
	rep, err := AnalyzeArchive(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(rep.Warnings, "\n")
	if !strings.Contains(joined, "budget") && len(rep.TruncatedEntries) == 0 {
		t.Fatalf("budget exhaustion not surfaced: warnings=%v truncated=%v endpoints=%v", rep.Warnings, rep.TruncatedEntries, rep.APIEndpoints)
	}
	if len(rep.APIEndpoints) >= 4 {
		t.Fatalf("all 4 endpoints scanned despite 120-byte budget: %v", rep.APIEndpoints)
	}
	_ = os.Stdout
}
