package mobileanalysis

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// makeDEXFixtureRaw builds a synthetic minimal DEX: header (112 bytes) +
// string_ids + type_ids + class_defs, then one string_data_item per
// descriptor appended in order. Descriptors must be <128 bytes so the
// UTF-16-length ULEB128 is a single byte (all test descriptors are).
// Ported from the Biaz makeDEXFixture builder.
func makeDEXFixtureRaw(version string, descriptors []string) []byte {
	n := len(descriptors)
	data := make([]byte, 112+n*40)
	copy(data, []byte("dex\n"+version+"\x00"))
	binary.LittleEndian.PutUint32(data[36:], 112)
	binary.LittleEndian.PutUint32(data[40:], 0x12345678)
	for _, v := range []struct{ off, count, start int }{{56, n, 112}, {64, n, 112 + n*4}, {96, n, 112 + n*8}} {
		binary.LittleEndian.PutUint32(data[v.off:], uint32(v.count))
		binary.LittleEndian.PutUint32(data[v.off+4:], uint32(v.start))
	}
	for i, desc := range descriptors {
		binary.LittleEndian.PutUint32(data[112+i*4:], uint32(len(data)))
		binary.LittleEndian.PutUint32(data[112+n*4+i*4:], uint32(i))
		binary.LittleEndian.PutUint32(data[112+n*8+i*32:], uint32(i))
		data = append(data, byte(len(desc)))
		data = append(data, desc...)
		data = append(data, 0)
	}
	binary.LittleEndian.PutUint32(data[32:], uint32(len(data)))
	return data
}

// makeDEXFixture takes dotted names ("example.A") and stores their canonical
// descriptors ("Lexample/A;"), like the Biaz builder.
func makeDEXFixture(names ...string) []byte {
	descs := make([]string, len(names))
	for i, name := range names {
		descs[i] = "L" + strings.ReplaceAll(name, ".", "/") + ";"
	}
	return makeDEXFixtureRaw("035", descs)
}

func TestIndexDEXClassesValidAndVersions(t *testing.T) {
	valid := makeDEXFixture("example.A", "example.B$Inner")
	got, err := IndexDEXClasses(bytes.NewReader(valid), int64(len(valid)))
	if err != nil {
		t.Fatalf("valid DEX rejected: %v", err)
	}
	if strings.Join(got, ",") != "Lexample/A;,Lexample/B$Inner;" {
		t.Fatalf("descriptors = %v, want class_defs order verbatim", got)
	}
	// Empty class table is a valid (empty) index.
	got, err = IndexDEXClasses(bytes.NewReader(makeDEXFixture()), 112)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty DEX: got=%v err=%v, want empty/nil", got, err)
	}
	for _, v := range []string{"035", "036", "037", "038", "039", "040"} {
		vv := makeDEXFixtureRaw(v, []string{"La;"})
		if _, err := IndexDEXClasses(bytes.NewReader(vv), int64(len(vv))); err != nil {
			t.Errorf("version %s rejected: %v", v, err)
		}
	}
	for _, v := range []string{"034", "041", "999", "03x"} {
		vv := makeDEXFixtureRaw(v, []string{"La;"})
		if _, err := IndexDEXClasses(bytes.NewReader(vv), int64(len(vv))); err == nil {
			t.Errorf("version %s accepted, want rejection", v)
		}
	}
}

func TestIndexDEXClassesRejectsHeaderCorruption(t *testing.T) {
	valid := makeDEXFixture("example.A", "example.B$Inner")
	// Offsets: 32 file_size, 36 header_size, 40 endian, 60 string_off,
	// 68 type_off, 100 class_off, 112 first string_data_off.
	for _, off := range []int{32, 36, 40, 60, 68, 100, 112} {
		bad := bytes.Clone(valid)
		binary.LittleEndian.PutUint32(bad[off:], 0xffffffff)
		if _, err := IndexDEXClasses(bytes.NewReader(bad), int64(len(bad))); err == nil {
			t.Errorf("accepted corrupt offset %d", off)
		}
	}
	badMagic := bytes.Clone(valid)
	badMagic[0] = 'x'
	if _, err := IndexDEXClasses(bytes.NewReader(badMagic), int64(len(badMagic))); err == nil {
		t.Error("accepted bad magic")
	}
	// Declared size must match the header file_size exactly.
	if _, err := IndexDEXClasses(bytes.NewReader(valid), int64(len(valid))-1); err == nil {
		t.Error("accepted size smaller than header file_size")
	}
	if _, err := IndexDEXClasses(bytes.NewReader(valid), int64(len(valid))+1); err == nil {
		t.Error("accepted size larger than header file_size")
	}
	// Size caps and degenerate inputs.
	if _, err := IndexDEXClasses(bytes.NewReader(valid), maxDEXFileBytes+1); err == nil {
		t.Error("accepted size over 256 MiB cap")
	}
	if _, err := IndexDEXClasses(bytes.NewReader(valid), 111); err == nil {
		t.Error("accepted size under header size")
	}
	if _, err := IndexDEXClasses(nil, int64(len(valid))); err == nil {
		t.Error("accepted nil reader")
	}
	// class_defs count over the 2M cap.
	badCount := bytes.Clone(valid)
	binary.LittleEndian.PutUint32(badCount[96:], 2_000_001)
	if _, err := IndexDEXClasses(bytes.NewReader(badCount), int64(len(badCount))); err == nil {
		t.Error("accepted >2M class_defs")
	}
	// Out-of-range type / descriptor indices (in-range tables, bad links).
	for _, tc := range []struct {
		name string
		off  int // offset to poison
	}{
		{"class type idx", 112 + 2*8},      // first class_def_item.class_type_idx
		{"type descriptor idx", 112 + 2*4}, // first type_id descriptor_idx
		{"string_data off == size", 112},   // first string_id offset -> patched below
	} {
		bad := bytes.Clone(valid)
		if tc.name == "string_data off == size" {
			binary.LittleEndian.PutUint32(bad[tc.off:], uint32(len(bad)))
		} else {
			binary.LittleEndian.PutUint32(bad[tc.off:], 0xffffff00)
		}
		if _, err := IndexDEXClasses(bytes.NewReader(bad), int64(len(bad))); err == nil {
			t.Errorf("accepted out-of-range %s", tc.name)
		}
	}
}

func TestIndexDEXClassesRejectsBadDescriptors(t *testing.T) {
	for _, desc := range []string{
		"example.A;", // no L prefix
		"L;",         // too short
		"Lexample/A", // no ; suffix
		"Lx\ty;",     // tab
		"Lx\ny;",     // newline
		"L\xff;",     // invalid UTF-8
		"",           // empty
	} {
		vv := makeDEXFixtureRaw("035", []string{desc})
		if _, err := IndexDEXClasses(bytes.NewReader(vv), int64(len(vv))); err == nil {
			t.Errorf("accepted invalid descriptor %q", desc)
		}
	}
}

func TestIndexDEXClassesTruncationsAndMutationsNoPanic(t *testing.T) {
	valid := makeDEXFixture("example.A", "example.B$Inner")
	// Every proper prefix, with its own length as size, must error
	// (header file_size mismatch or sub-header size), never panic.
	for i := 0; i < len(valid); i++ {
		if _, err := IndexDEXClasses(bytes.NewReader(valid[:i]), int64(i)); err == nil {
			t.Fatalf("accepted prefix of %d bytes", i)
		}
	}
	// Every proper prefix presented at full size must error (EOF walks), no panic.
	for i := 0; i < len(valid); i++ {
		_, _ = IndexDEXClasses(bytes.NewReader(valid[:i]), int64(len(valid)))
	}
	// Deterministic pseudo-random byte flips anywhere must never panic.
	seed := uint32(0x9e3779b9)
	next := func() uint32 { seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5; return seed }
	for iter := 0; iter < 500; iter++ {
		bad := bytes.Clone(valid)
		for flips := 1 + int(next()%4); flips > 0; flips-- {
			bad[next()%uint32(len(bad))] = byte(next())
		}
		_, _ = IndexDEXClasses(bytes.NewReader(bad), int64(len(bad)))
	}
}

func TestIsDEXClassMember(t *testing.T) {
	for _, tc := range []struct {
		base string
		want bool
	}{
		{"classes.dex", true},
		{"classes2.dex", true},
		{"classes9.dex", true},
		{"classes10.dex", true},
		{"classes123.dex", true},
		{"classes1.dex", false},
		{"classes0.dex", false},
		{"classes01.dex", false},
		{"foo.dex", false},
		{"classes.dex.bak", false},
		{"myclasses.dex", false},
	} {
		if got := isDEXClassMember(tc.base); got != tc.want {
			t.Errorf("isDEXClassMember(%q) = %v, want %v", tc.base, got, tc.want)
		}
	}
}

func buildOrderedTestZip(t *testing.T, names []string, bodies [][]byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(bodies[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "app.apk")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAnalyzeArchiveIndexesDEXClasses(t *testing.T) {
	// Trailing URL bytes (with file_size adjusted) prove the single DEX read
	// still text-scans its prefix while the class index walks the tables.
	dexWithURL := makeDEXFixture("com.example.MainActivity", "com.example.ApiClient")
	dexWithURL = append(dexWithURL, []byte(" https://dexcorp.com/api/v1 ")...)
	binary.LittleEndian.PutUint32(dexWithURL[32:], uint32(len(dexWithURL)))

	p := buildOrderedTestZip(t,
		[]string{"classes.dex", "classes2.dex"},
		[][]byte{dexWithURL, makeDEXFixture("com.example.Second", "com.example.MainActivity")})
	rep, err := AnalyzeArchive(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := "Lcom/example/ApiClient;,Lcom/example/MainActivity;,Lcom/example/Second;"
	if strings.Join(rep.DexClasses, ",") != want {
		t.Fatalf("DexClasses = %v, want sorted distinct %s", rep.DexClasses, want)
	}
	// 2 + 2 definitions seen; the duplicate MainActivity counts toward the
	// total but is stored once.
	if rep.DexClassCount != 4 || rep.Counts["dex_classes"] != 4 || rep.Counts["dex_files"] != 2 {
		t.Fatalf("count=%d counts=%v, want 4 / dex_classes=4 dex_files=2", rep.DexClassCount, rep.Counts)
	}
	if rep.DexClassesTruncated {
		t.Fatalf("unexpected truncation (warnings=%v)", rep.Warnings)
	}
	found := false
	for _, u := range rep.APIEndpoints {
		if strings.Contains(u, "dexcorp.com") {
			found = true
		}
	}
	if !found {
		t.Fatalf("DEX text prefix no longer scanned; endpoints=%v", rep.APIEndpoints)
	}
}

func TestAnalyzeArchiveDEXStoreAndFileCaps(t *testing.T) {
	oldStore, oldFiles := maxStoredDEXClasses, dexFileCap
	maxStoredDEXClasses, dexFileCap = 2, 256
	t.Cleanup(func() { maxStoredDEXClasses, dexFileCap = oldStore, oldFiles })
	p := buildOrderedTestZip(t, []string{"classes.dex"}, [][]byte{
		makeDEXFixture("com.example.A", "com.example.B", "com.example.C"),
	})
	rep, err := AnalyzeArchive(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.DexClasses) != 2 || rep.DexClassCount != 3 || !rep.DexClassesTruncated {
		t.Fatalf("store cap: stored=%v count=%d truncated=%v, want 2/3/true", rep.DexClasses, rep.DexClassCount, rep.DexClassesTruncated)
	}

	oldFiles = dexFileCap
	dexFileCap = 1
	t.Cleanup(func() { dexFileCap = oldFiles })
	p = buildOrderedTestZip(t,
		[]string{"classes.dex", "classes2.dex"},
		[][]byte{makeDEXFixture("com.example.A"), makeDEXFixture("com.example.B")})
	rep, err = AnalyzeArchive(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.DexClassCount != 1 || rep.Counts["dex_files"] != 1 || !rep.DexClassesTruncated {
		t.Fatalf("file cap: count=%d counts=%v truncated=%v, want only first DEX indexed + truncated", rep.DexClassCount, rep.Counts, rep.DexClassesTruncated)
	}
	if len(rep.DexClasses) != 1 || rep.DexClasses[0] != "Lcom/example/A;" {
		t.Fatalf("file cap classes = %v, want only first DEX", rep.DexClasses)
	}
}

func TestAnalyzeArchiveDEXOversizeFallback(t *testing.T) {
	old := maxDEXFileBytes
	maxDEXFileBytes = 64 // smaller than the fixture: exercises the oversize branch
	t.Cleanup(func() { maxDEXFileBytes = old })
	p := buildOrderedTestZip(t, []string{"classes.dex"}, [][]byte{makeDEXFixture("com.example.A")})
	rep, err := AnalyzeArchive(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.DexClassCount != 0 || !rep.DexClassesTruncated {
		t.Fatalf("oversize: count=%d truncated=%v, want 0/true", rep.DexClassCount, rep.DexClassesTruncated)
	}
	if !strings.Contains(strings.Join(rep.Warnings, "\n"), "DEX index size cap") {
		t.Fatalf("oversize warning missing: %v", rep.Warnings)
	}
}

func TestAnalyzeArchiveNestedXAPKIndexesDEX(t *testing.T) {
	// Build inner APK (ordered) holding a manifest + DEX, then an XAPK shell.
	innerPath := buildOrderedTestZip(t,
		[]string{"AndroidManifest.xml", "classes.dex"},
		[][]byte{
			[]byte(`<manifest package="com.example.nested"/>`),
			makeDEXFixture("com.example.Nested"),
		})
	rawInner, err := os.ReadFile(innerPath)
	if err != nil {
		t.Fatal(err)
	}
	xapk := buildTestZip(t, map[string][]byte{
		"base.apk":         rawInner,
		"config.arm64.apk": []byte("not-a-zip-split"),
	})
	rep, err := AnalyzeArchive(xapk, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.DexClasses) != 1 || rep.DexClasses[0] != "Lcom/example/Nested;" || rep.DexClassCount != 1 {
		t.Fatalf("nested XAPK dex: classes=%v count=%d, want [Lcom/example/Nested;]/1", rep.DexClasses, rep.DexClassCount)
	}
}

func TestAnalyzeArchiveMalformedDEXSurfaced(t *testing.T) {
	// The 8-byte stub other tests use as a placeholder classes.dex must now
	// surface as a partial index, not vanish silently.
	p := buildOrderedTestZip(t, []string{"classes.dex"}, [][]byte{[]byte("dex\n035\x00")})
	rep, err := AnalyzeArchive(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.DexClassCount != 0 || len(rep.DexClasses) != 0 || !rep.DexClassesTruncated {
		t.Fatalf("malformed dex: count=%d classes=%v truncated=%v, want 0/[]/true", rep.DexClassCount, rep.DexClasses, rep.DexClassesTruncated)
	}
	if !strings.Contains(strings.Join(rep.Warnings, "\n"), "DEX class index skipped") {
		t.Fatalf("malformed dex warning missing: %v", rep.Warnings)
	}
}

func TestAnalyzeArchiveNonStandardDEXNotIndexed(t *testing.T) {
	p := buildOrderedTestZip(t,
		[]string{"classes1.dex", "foo.dex"},
		[][]byte{makeDEXFixture("com.example.A"), makeDEXFixture("com.example.B")})
	rep, err := AnalyzeArchive(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.DexClassCount != 0 || rep.DexClassesTruncated {
		t.Fatalf("non-standard dex members indexed: count=%d truncated=%v", rep.DexClassCount, rep.DexClassesTruncated)
	}
}
