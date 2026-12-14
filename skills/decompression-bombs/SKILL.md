---
name: decompression-bombs
category: vulnerabilities
aliases: ["zip_bomb", "decompression_bomb", "archive_bomb"]
description: Highly compressed archives and images that exhaust memory or disk on extraction
depends_on: []
---

# Decompression Bombs

A decompression bomb is a small file that expands to a huge amount of data.
The server reads the compressed bytes, trusts the declared size or the
compression ratio, and allocates or writes until memory or disk is gone. The
bug is a missing bound on the expanded size, not the compression itself.

## When This Applies

Use this file when any of these are true:

- The application accepts ZIP, GZIP, TAR, 7z, RAR, or XZ uploads.
- An import feature extracts an archive and processes the files.
- An image upload is decoded and resized.
- A document converter expands an embedded archive.
- A backup or restore feature extracts a user-supplied file.
- A preview or thumbnail service decodes the file.

## Mechanics and Parser Model

Compression ratios can be enormous. A DEFLATE stream of repeated zeros can
expand thousands of times; nested archives multiply the ratio; a ZIP quine
contains itself.

Shapes:

| Shape | Mechanism |
| --- | --- |
| Classic zip bomb | One file, high ratio |
| Nested zip | Archive inside archive; each layer expands |
| Zip quine | A zip that contains itself; recursive extraction |
| Gzip bomb | A single gzip stream with a huge output |
| Tar bomb | Sparse or repeated files |
| Image bomb | Small file, huge dimensions (decompression in memory) |
| XML bomb | Entity expansion (billion laughs) |

The danger is the expanded size, not the upload size. A 1 MB upload can
expand to 10 GB. The server must cap the output, not just the input.

Path traversal is a sibling bug: an archive entry named `../../etc/passwd`
writes outside the extraction directory. That is a file-write class, but it
often appears with archive handling and is worth testing at the same time.

Ratios and bounds:

- A DEFLATE ratio of 1000:1 is easy; 10,000:1 is possible with zeros.
- Nested archives multiply: 10 layers of 10 MB become 10 GB.
- A zip quine can recurse without an external payload.
- An image's decoded size is width × height × channels, not the file size.
- A tar entry can declare a huge size with sparse data.

The fix is an output budget: a maximum expanded size, a maximum file count,
a maximum depth, and a timeout. An input-size limit alone is not a defense.

Safe testing:

- Use a test tenant and a disposable volume.
- Cap the test expansion at a few hundred MB.
- Watch memory and disk; stop before the host is affected.
- Use a small ratio that still proves the missing bound.
- Do not upload a bomb to a shared production environment.

What to measure:

- Compressed size versus expanded size.
- Peak memory during extraction.
- Free disk before and after.
- Wall time for the extraction.
- File count and maximum path length.
- Whether the extraction runs in-process or in a worker.

A bound on one dimension is not a bound on the others. A server may cap the
upload at 10 MB and still allow a 10 GB expansion.

## Target Signals

- An upload accepts `.zip`, `.gz`, `.tar`, `.7z`, or `.rar`.
- The response mentions extraction, import, preview, or conversion.
- The upload limit is on the compressed size only.
- The server reports the uncompressed size or the file count.
- A thumbnail or preview is generated from the file.
- The error is a timeout, an OOM, or a disk-full message.

## Probes

Use a small, controlled ratio and a test environment. Do not fill a
production disk.

| Probe | File | Control | What it proves |
| --- | --- | --- | --- |
| High ratio | 10 MB of zeros compressed | a small text file | The server expands without a cap |
| Nested | two layers, each 10x | one layer | The extraction recurses |
| Gzip | a gzip with a large output | small output | The stream expands |
| Image | a PNG with huge dimensions | a normal PNG | The decoder allocates by dimensions |
| XML | nested entities | a small XML | Entity expansion |
| Path traversal | entry `../../x` | normal entry | The extraction writes outside |
| File count | many tiny entries | a few entries | Inode or zip-slip limits |

Stop at a size that shows the missing bound, not at a full disk. A 100 MB
expansion is enough to prove the bug in a test tenant.

Test plan:

1. Upload a small benign archive; record the extraction behavior.
2. Upload a 100:1 archive; check the expanded size.
3. Increase to 1000:1 if the server allows.
4. Test one nested layer.
5. Test a path-traversal entry separately.
6. Stop at the first missing bound.

## Payload Variants

```text
# A file of N zeros compressed with DEFLATE; ratio grows with N.
# Keep N small enough for a test environment.
```

```text
# Nested archive: outer.zip contains inner.zip contains payload.
```

```text
# ZIP entry name:
../../../../tmp/owned
```

```text
# XML:
<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;...">]>
```

For images, a small file with dimensions such as 50000×50000 decodes to a
large pixel buffer even when the compressed bytes are small.

## Deployment Matrix

| Stack | Bound | Practical difference |
| --- | --- | --- |
| Python `zipfile` | No output cap by default | `ZipFile.read` allocates |
| Java `ZipInputStream` | No output cap | Streaming helps only if capped |
| Node `adm-zip` | No output cap | Synchronous, blocks the event loop |
| Go `archive/zip` | No output cap | Streaming with a limited reader |
| ImageMagick | Pixel/dimension limits | Policy may cap |
| libvips | Sequential access | Lower memory, still needs a cap |
| 7-Zip / unrar | Depends on flags | Nested archives recurse |

## Proof Minimum

A triager accepts this class only with:

1. The upload file and its compressed size.
2. The expanded size or the resource that was exhausted.
3. A control file of similar compressed size that is processed normally.
4. The server error: OOM, timeout, disk full, or a killed worker.
5. The environment and the limit that was missing.
6. For path traversal, the written path and the file.

A large file is not a bomb. The proof is a small file that expands beyond
the expected bound.

## False-Positive Traps

- **The server caps output.** A 413 or a decompression error is the defense.
- **Streaming with a limit.** A reader that stops at 10 MB is safe.
- **The upload is rejected by size.** A compressed-size cap may still allow a
  bomb; check the expanded cap.
- **The image library has a pixel limit.** A dimension cap is the defense.
- **The environment is a sandbox.** A container with a memory limit dies, but
  the bug is still real; label the blast radius.
- **The file is not extracted.** A stored archive with no extraction path is
  not a bomb.

## Impact Ceiling

This class reaches:

- Memory exhaustion and worker crashes.
- Disk exhaustion and a full volume.
- CPU exhaustion during decompression.
- A denial of service for other tenants.
- Path traversal and arbitrary file write when extraction is naive.

It does not reach code execution by itself. A file write to a webroot or a
cron path is a chain; prove the write and the execution separately.

Severity depends on the bound and the host. A single worker that restarts is
medium; a shared disk that fills is high; a path traversal that overwrites a
config is the chain to critical.

A bomb is often a low-severity DoS on its own. Report the ratio, the resource,
and the recovery; do not inflate it to RCE without the write chain.

## Chains

- **Zip bomb -> worker crash.** A few uploads kill the pool.
- **Nested zip -> disk full.** The extraction recurses until the volume is
  full.
- **Image bomb -> memory OOM.** The decoder allocates by dimensions.
- **Path traversal -> config overwrite.** The archive writes a config or a
  cron file.
- **XML bomb -> parser OOM.** Entity expansion consumes memory.

## Disclosed Anchors

- CWE-409: Improper Handling of Highly Compressed Data (Data Amplification).
- CWE-400: Uncontrolled Resource Consumption.
- CWE-22: Path Traversal (archive entry names).
- OWASP File Upload Cheat Sheet: size, type, and extraction limits.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Output cap.** The server stops at a configured size.
- **Streaming.** The reader processes in chunks with a limit.
- **Memory limit.** The container dies, but the service restarts; the bug is
  a DoS, not a leak.
- **Upload size.** A compressed-size cap may still allow a ratio bomb; check
  both.
- **Path sanitization.** The entry name is normalized and rejected.
- **File count limit.** The extractor caps the number of entries.
- **Depth limit.** Nested archives are rejected after one layer.
- **Timeout.** The extractor stops after a few seconds.
- **Quota.** The volume has a per-tenant quota and the extraction fails
  safely.
- **Separate worker.** The extraction runs in an isolated process with a
  memory cap.

## When Not to Use

- The server enforces an expanded-size cap and a file-count cap.
- The archive is never extracted.
- The image decoder has a dimension cap.
- The program excludes availability or upload testing.
- The only file is a mock with no extraction path.
- The extractor enforces an expanded-size cap, a depth cap, and a count cap.
- The upload is stored but never decompressed.
- The extractor runs with a strict timeout and a size cap.
- The archive is scanned and rejected before extraction if the declared
  output exceeds the budget.
- The extraction is recursive-depth-limited.

## Detection Engineering

- A small upload that expands to a large size.
- A nested archive.
- An image with huge dimensions.
- A disk-full or OOM error after an upload.
- A path traversal entry in an archive.
- A file count above the baseline.

## Remediation

- Cap the expanded size and the file count.
- Cap the recursion depth.
- Cap the image dimensions.
- Reject absolute and `..` entries.
- Extract in a sandbox with a quota.
- Add a bomb test with a small ratio.

## Tooling and Lab

```bash
# A 100:1 test archive
python -c "import zipfile; z=zipfile.ZipFile('/tmp/x.zip','w'); z.writestr('x','0'*1000000); z.close()"
```

Use a test volume and a small ratio.

## Case Shapes

- **Zip bomb.** A 1 MB file expands to 10 GB.
- **Nested.** Ten layers multiply.
- **Image.** A 50000x50000 PNG decodes to a huge buffer.
- **Zip slip.** An entry writes outside the base.
- **XML.** Entity expansion consumes memory.

## Operator Checklist

1. Identify the upload and the extractor.
2. Upload a benign archive.
3. Upload a 100:1 archive.
4. Check the expanded size and the disk.
5. Record the missing bound.
6. Stop before the disk fills.

## Variant Notes

- **Output cap.** A control.
- **Streaming.** A limited reader is a control.
- **Depth.** A recursion cap is a control.
- **Image.** A pixel cap is a control.
- **Path.** A normalized entry is a control.

## Evidence Details

- The archive and the ratio.
- The expanded size.
- The error.
- The control.
- The environment.

## Archive Review

- Is the output size capped?
- Is the file count capped?
- Is the depth capped?
- Is the path normalized?
- Is the image dimension capped?
- Is the extractor sandboxed?

## Bomb Review

- A 100:1 archive.
- A nested archive.
- A zip quine.
- An image bomb.
- An XML bomb.

## Final Checks

- The output cap is missing.
- The depth cap is missing.
- The path check is missing.
- The image cap is missing.
- The environment is disposable.

## Remediation Examples

```python
# Cap the output
with zipfile.ZipFile(path) as z:
    total = sum(i.file_size for i in z.infolist())
    if total > MAX: raise ValueError
```

```python
# Cap the depth
if depth > 1: raise ValueError
```

## Lab Notes

Use a test volume and a 100:1 archive.

## Field Notes

- An output cap is a control.
- A depth cap is a control.
- A path check is a control.
- A pixel cap is a control.
- A sandbox is a control.

## Limits

- One missing bound is enough.
- One disk fill is enough.
- One path write is enough.

## Final Checklist

- The output cap is missing.
- The depth cap is missing.
- The path check is missing.
- The image cap is missing.
- The environment is disposable.
- The volume is limited.
- The file is removed.

## Evidence

- The archive and the ratio.
- The expanded size.
- The error.
- The control.
- The environment.
- An output cap is a control.
- A depth cap is a control.
- A path check is a control.
- A pixel cap is a control.
- A sandbox is a control.
- A disk fill is the impact.
- A path write is the impact.
- A small ratio is the test.
- An output cap is a control.
- A depth cap is a control.
- A path check is a control.
- A pixel cap is a control.
- An output cap is a control.
- A depth cap is a control.
- An output cap is a control.
