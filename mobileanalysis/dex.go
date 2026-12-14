package mobileanalysis

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

// DEX class indexing (port of the Biaz reverse_dex_index walker): only the
// header, string_ids, type_ids and class_defs tables are read — no method or
// field listings, no VM. Every offset is bounds-checked against the declared
// size before use, and every failure is an error, never a panic, because DEX
// bytes come from untrusted archives.

// Hard indexer caps from the Biaz implementation.
const (
	// maxDEXClassesPerFile caps class_defs in one DEX header (2M).
	maxDEXClassesPerFile = 2_000_000
	// maxDEXClassesTotal caps class definitions counted across all DEX files
	// of one archive (2M, as in Biaz's index writer).
	maxDEXClassesTotal = 2_000_000
	// dexDescriptorWindow bounds one string_data_item read: a class
	// descriptor must terminate within this many bytes of its offset.
	dexDescriptorWindow = 4096
	// dexTextScanBytes preserves the historical .dex text-scan prefix: only
	// this many leading bytes feed the URL/secret regexes, charged against
	// the 48 MiB scan budget like every other high-signal entry.
	dexTextScanBytes = int64(6 << 20)
)

// Vars so tests can shrink them (same pattern as maxEntryReadBytes).
var (
	// maxDEXFileBytes caps one DEX handed to the indexer (256 MiB). In
	// AnalyzeArchive the read is additionally charged against the archive-wide
	// maxTotalReadBytes budget, so this is a per-file ceiling, not an allocation
	// promise.
	maxDEXFileBytes = int64(256 << 20)
	// dexFileCap caps how many classes*.dex members of one archive are
	// indexed (256); further DEX files set DexClassesTruncated instead of
	// being read.
	dexFileCap = 256
	// maxStoredDEXClasses caps len(MobileReport.DexClasses) (5000). The full
	// count still lands in DexClassCount; exceeding the store cap sets
	// DexClassesTruncated.
	maxStoredDEXClasses = 5000
)

// dexMemberRe matches standard multidex members: classes.dex, classes2.dex …
// classes9.dex, classes10.dex … (not classes0/classes1, mirroring Biaz).
var dexMemberRe = regexp.MustCompile(`^classes(?:[2-9]|[1-9][0-9]+)?\.dex$`)

// isDEXClassMember reports whether a lowercased entry base name is a standard
// classes*.dex member worth indexing.
func isDEXClassMember(base string) bool {
	return dexMemberRe.MatchString(base)
}

var errDEXClassBudget = errors.New("dex class budget exceeded")

// IndexDEXClasses walks one DEX file and returns its class descriptors in
// class_defs order, verbatim as stored (e.g. "Lcom/example/A;"). Duplicates
// are preserved; callers that need a deduplicated set must build one.
//
// Validation (all failures are errors, no partial result): size must be in
// [112, 256 MiB]; magic "dex\n", version 035–040, header size 112, endian
// 0x12345678, and the header file_size must equal size; the string/type/
// class_defs tables must lie inside size and class_defs must hold at most
// 2M entries; every class's type → descriptor-string → string-data offsets
// must be in range, and each descriptor must be a valid UTF-8 "L…;" string
// terminating within a 4 KiB window.
func IndexDEXClasses(r io.ReaderAt, size int64) ([]string, error) {
	if r == nil {
		return nil, fmt.Errorf("mobileanalysis: dex: nil reader")
	}
	var out []string
	if err := indexDEXClasses(r, size, func(desc string) error {
		out = append(out, desc)
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

func indexDEXClasses(r io.ReaderAt, size int64, emit func(string) error) error {
	if size < 112 || size > maxDEXFileBytes {
		return fmt.Errorf("mobileanalysis: dex: size %d outside [112, %d]", size, maxDEXFileBytes)
	}
	var h [112]byte
	if _, err := r.ReadAt(h[:], 0); err != nil {
		return fmt.Errorf("mobileanalysis: dex: read header: %w", err)
	}
	version := string(h[4:7])
	versionOK := h[4] >= '0' && h[4] <= '9' && h[5] >= '0' && h[5] <= '9' && h[6] >= '0' && h[6] <= '9'
	if string(h[:4]) != "dex\n" || h[7] != 0 || !versionOK || version < "035" || version > "040" ||
		binary.LittleEndian.Uint32(h[40:44]) != 0x12345678 ||
		int64(binary.LittleEndian.Uint32(h[32:36])) != size ||
		binary.LittleEndian.Uint32(h[36:40]) != 112 {
		return fmt.Errorf("mobileanalysis: dex: bad header or unsupported version %q (want dex 035-040, header 112, endian 0x12345678, file_size == size)", version)
	}
	stringsN, stringsOff := int64(binary.LittleEndian.Uint32(h[56:])), int64(binary.LittleEndian.Uint32(h[60:]))
	typesN, typesOff := int64(binary.LittleEndian.Uint32(h[64:])), int64(binary.LittleEndian.Uint32(h[68:]))
	classesN, classesOff := int64(binary.LittleEndian.Uint32(h[96:])), int64(binary.LittleEndian.Uint32(h[100:]))
	valid := func(off, n, stride int64) bool {
		return off >= 0 && off <= size && n >= 0 && n <= (size-off)/stride
	}
	if !valid(stringsOff, stringsN, 4) || !valid(typesOff, typesN, 4) ||
		!valid(classesOff, classesN, 32) || classesN > maxDEXClassesPerFile {
		return fmt.Errorf("mobileanalysis: dex: string/type/class table out of bounds (strings %d@%d, types %d@%d, classes %d@%d, size %d)",
			stringsN, stringsOff, typesN, typesOff, classesN, classesOff, size)
	}
	read32 := func(off int64) (int64, error) {
		var b [4]byte
		if _, err := r.ReadAt(b[:], off); err != nil {
			return 0, fmt.Errorf("mobileanalysis: dex: read at %d: %w", off, err)
		}
		return int64(binary.LittleEndian.Uint32(b[:])), nil
	}
	for i := int64(0); i < classesN; i++ {
		t, err := read32(classesOff + i*32) // class_type_idx: first u32 of class_def_item
		if err != nil {
			return err
		}
		if t >= typesN {
			return fmt.Errorf("mobileanalysis: dex: class %d type index %d out of range (types=%d)", i, t, typesN)
		}
		s, err := read32(typesOff + t*4) // descriptor_idx into string_ids
		if err != nil {
			return err
		}
		if s >= stringsN {
			return fmt.Errorf("mobileanalysis: dex: class %d descriptor index %d out of range (strings=%d)", i, s, stringsN)
		}
		off, err := read32(stringsOff + s*4) // string_data_off
		if err != nil {
			return err
		}
		if off >= size {
			return fmt.Errorf("mobileanalysis: dex: class %d string offset %d out of range (size=%d)", i, off, size)
		}
		window := size - off
		if window > dexDescriptorWindow {
			window = dexDescriptorWindow
		}
		br := bufio.NewReaderSize(io.NewSectionReader(r, off, window), 4096)
		// string_data_item starts with the UTF-16 length as ULEB128 (≤5 bytes).
		for j := 0; j < 5; j++ {
			v, e := br.ReadByte()
			if e != nil {
				return fmt.Errorf("mobileanalysis: dex: class %d truncated string_data: %w", i, e)
			}
			if v&0x80 == 0 {
				break
			}
			if j == 4 {
				return fmt.Errorf("mobileanalysis: dex: class %d invalid ULEB128 length", i)
			}
		}
		raw, err := br.ReadBytes(0)
		if err != nil {
			return fmt.Errorf("mobileanalysis: dex: class %d descriptor truncated or over %d-byte window", i, dexDescriptorWindow)
		}
		name := string(raw[:len(raw)-1]) // strip NUL terminator
		if len(name) < 3 || name[0] != 'L' || name[len(name)-1] != ';' ||
			!utf8.ValidString(name) || strings.ContainsAny(name, "\t\n\r") {
			return fmt.Errorf("mobileanalysis: dex: class %d invalid descriptor %q", i, name)
		}
		if err := emit(name); err != nil {
			return err
		}
	}
	return nil
}

// inspectDEXEntry reads one classes*.dex member exactly once (through the
// IN-29 readEntry budget) and both text-scans a bounded prefix — preserving
// the historical 6 MiB .dex scan charged to the 48 MiB scan budget — and
// indexes its full class list. Oversized or over-cap files are surfaced via
// DexClassesTruncated + a warning instead of being silently skipped.
func (a *scanAccumulator) inspectDEXEntry(zf *zip.File, label string, rep *MobileReport) {
	if zf.UncompressedSize64 > uint64(maxDEXFileBytes) {
		a.dexTruncated = true
		rep.Warnings = append(rep.Warnings, fmt.Sprintf(
			"entry %s exceeds DEX index size cap (%d bytes); class index skipped for this file", label, maxDEXFileBytes))
		a.scanDEXTextPrefix(zf, label, rep)
		return
	}
	if a.dexFiles >= dexFileCap {
		a.dexTruncated = true
		if !a.dexCapWarned {
			a.dexCapWarned = true
			rep.Warnings = append(rep.Warnings, fmt.Sprintf(
				"DEX class index: file cap (%d) reached; remaining classes*.dex members not indexed", dexFileCap))
		}
		return
	}
	a.dexFiles++
	raw, ok := a.readEntry(zf, label, rep, maxDEXFileBytes)
	if !ok {
		// Budget exhausted (already warned by readEntry) or unreadable entry:
		// the index for this archive is partial by definition.
		a.dexTruncated = true
		return
	}
	a.scanDEXTextPrefixBytes(raw, label)
	a.collectDEXClasses(raw, label, rep)
}

// scanDEXTextPrefix is the oversized-DEX fallback: the historical bounded
// text scan, without indexing.
func (a *scanAccumulator) scanDEXTextPrefix(zf *zip.File, label string, rep *MobileReport) {
	if a.totalScanned >= maxTotalScanBytes {
		return
	}
	if raw, ok := a.readEntry(zf, label, rep, dexTextScanBytes); ok {
		a.scanDEXTextPrefixBytes(raw, label)
	}
}

func (a *scanAccumulator) scanDEXTextPrefixBytes(raw []byte, label string) {
	if a.totalScanned >= maxTotalScanBytes {
		return
	}
	n := int64(len(raw))
	if n > dexTextScanBytes {
		n = dexTextScanBytes
	}
	a.totalScanned += n
	scanTextForMobileSignals(raw[:n], label, a)
}

// collectDEXClasses indexes already-read DEX bytes into the accumulator:
// DexClassCount semantics are "class definitions seen across indexed DEX
// files" (duplicates across files counted per definition), while
// DexClasses stores each distinct descriptor once up to maxStoredDEXClasses.
func (a *scanAccumulator) collectDEXClasses(raw []byte, label string, rep *MobileReport) {
	if a.dexClassSeen == nil {
		a.dexClassSeen = map[string]bool{}
	}
	err := indexDEXClasses(bytes.NewReader(raw), int64(len(raw)), func(desc string) error {
		if a.dexClassTotal >= maxDEXClassesTotal {
			a.dexTruncated = true
			return errDEXClassBudget
		}
		a.dexClassTotal++
		if a.dexClassSeen[desc] {
			return nil
		}
		if len(a.dexClasses) >= maxStoredDEXClasses {
			a.dexTruncated = true
			return nil
		}
		a.dexClassSeen[desc] = true
		a.dexClasses = append(a.dexClasses, desc)
		return nil
	})
	if err == nil {
		return
	}
	a.dexTruncated = true
	if errors.Is(err, errDEXClassBudget) {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf(
			"DEX class index: total class budget (%d) exceeded at %s; index is partial", maxDEXClassesTotal, label))
		return
	}
	rep.Warnings = append(rep.Warnings, fmt.Sprintf("DEX class index skipped for %s: %v", label, err))
}
