package mobilereverse

import (
	"archive/zip"
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"obsidra/mobileanalysis"
)

const (
	maxDexFileBytes  = int64(256 << 20)
	maxDexFiles      = 256
	maxDexClasses    = 2_000_000
	maxDexEntryBytes = int64(256 << 20)
)

var dexMember = regexp.MustCompile(`^classes(?:[2-9]|[1-9][0-9]+)?\.dex$`)

// WriteDEXClassIndex streams classes*.dex entries through the tested DEX
// parser and writes a complete class -> DEX map as TSV (dotted class names, one
// row per class definition). It uses no JVM and never returns an empty
// "no classes" coverage conclusion: an APK without standard classes*.dex is an
// error. Bounds mirror Biaz: <=256 DEX files, <=256 MiB per DEX, <=2M classes.
func WriteDEXClassIndex(ctx context.Context, apkPath, outputDir string, log io.Writer) (classes int, dexFiles int, err error) {
	archive, err := zip.OpenReader(apkPath)
	if err != nil {
		return 0, 0, fmt.Errorf("open APK for DEX index: %w", err)
	}
	defer archive.Close()

	tsv, err := os.OpenFile(filepath.Join(outputDir, "classes.tsv"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return 0, 0, err
	}
	defer tsv.Close()
	w := bufio.NewWriterSize(tsv, 64<<10)
	if _, err = w.WriteString("class\tdex\n"); err != nil {
		return 0, 0, err
	}

	seen := map[string]bool{}
	total := 0
	for _, entry := range archive.File {
		if !dexMember.MatchString(entry.Name) {
			continue
		}
		if seen[entry.Name] {
			return total, dexFiles, fmt.Errorf("duplicate DEX member %s; refusing ambiguous input", entry.Name)
		}
		if len(seen) >= maxDexFiles {
			return total, dexFiles, fmt.Errorf("DEX index budget exceeded: more than %d classes*.dex members", maxDexFiles)
		}
		if entry.FileInfo().IsDir() || entry.UncompressedSize64 > uint64(maxDexEntryBytes) {
			return total, dexFiles, fmt.Errorf("DEX member %s exceeds %d MiB or is not a regular file", entry.Name, maxDexEntryBytes>>20)
		}
		seen[entry.Name] = true
		dexFiles++
		if err = ctx.Err(); err != nil {
			return total, dexFiles, err
		}
		in, e := entry.Open()
		if e != nil {
			return total, dexFiles, fmt.Errorf("%s: %w", entry.Name, e)
		}
		// Stream to a temp file so a 256 MiB DEX never lives on the Go heap.
		tmp, e := os.CreateTemp(outputDir, ".dex-index-*")
		if e != nil {
			in.Close()
			return total, dexFiles, e
		}
		n, copyErr := io.Copy(tmp, io.LimitReader(in, maxDexEntryBytes+1))
		in.Close()
		if copyErr == nil && (n > maxDexEntryBytes || uint64(n) != entry.UncompressedSize64) {
			copyErr = fmt.Errorf("DEX size mismatch (copied %d, declared %d)", n, entry.UncompressedSize64)
		}
		if copyErr == nil {
			if _, seekErr := tmp.Seek(0, io.SeekStart); seekErr != nil {
				copyErr = seekErr
			}
		}
		if copyErr == nil {
			desc, ierr := mobileanalysis.IndexDEXClasses(tmp, n)
			if ierr != nil {
				copyErr = ierr
			} else {
				for i, d := range desc {
					if i%256 == 0 {
						if err = ctx.Err(); err != nil {
							copyErr = err
							break
						}
					}
					total++
					if total > maxDexClasses {
						copyErr = fmt.Errorf("class index budget exceeded: more than %d class definitions", maxDexClasses)
						break
					}
					if len(d) < 3 || d[0] != 'L' || d[len(d)-1] != ';' {
						copyErr = fmt.Errorf("%s: invalid class descriptor %q", entry.Name, d)
						break
					}
					class := strings.ReplaceAll(d[1:len(d)-1], "/", ".")
					if _, e = fmt.Fprintf(w, "%s\t%s\n", class, entry.Name); e != nil {
						copyErr = e
						break
					}
				}
			}
		}
		tmp.Close()
		os.Remove(tmp.Name())
		if copyErr != nil {
			return total, dexFiles, fmt.Errorf("%s: %w", entry.Name, copyErr)
		}
	}
	if dexFiles == 0 {
		return 0, 0, fmt.Errorf("APK has no standard classes*.dex; refusing to write an empty class index")
	}
	if err = w.Flush(); err != nil {
		return total, dexFiles, err
	}
	if _, err = fmt.Fprintf(log, "DEX class index: %d classes in %d DEX files; classes.tsv (class\\tdex), no methods/fields\n", total, dexFiles); err != nil {
		return total, dexFiles, err
	}
	return total, dexFiles, nil
}
