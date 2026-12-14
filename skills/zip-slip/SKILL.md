---
name: zip-slip
category: vulnerabilities
aliases: ["zip_slip", "archive_path_traversal", "zip_traversal"]
description: Archive entry names and links that write outside the extraction directory
depends_on: []
---

# Zip Slip

Zip slip is path traversal through an archive entry name. The archive is valid;
the names are not. An entry called `../../etc/cron.d/job` or `/var/www/x`
writes outside the extraction directory when the extractor joins the name to a
base path without normalizing it. Symlinks and hardlinks extend the same bug
to arbitrary reads and writes.

## When This Applies

Use this file when any of these are true:

- The application accepts ZIP, TAR, 7z, RAR, or another archive upload.
- An import, restore, plugin, theme, or backup feature extracts an archive.
- A build or CI job extracts an artifact from a user-controlled source.
- A package manager or updater unpacks a bundle.
- The extractor preserves symlinks or hardlinks.
- The archive is extracted to a directory the process can write.

## Mechanics and Parser Model

The extractor usually does:

```python
target = os.path.join(base, entry.name)
os.makedirs(os.path.dirname(target), exist_ok=True)
write(target, entry.data)
```

If `entry.name` is `../../etc/cron.d/job`, `target` escapes `base`. If it is
absolute, `os.path.join` may discard `base` entirely.

Entry-name tricks:

| Trick | Example | Effect |
| --- | --- | --- |
| Dot dot | `../../etc/passwd` | Parent traversal |
| Absolute | `/var/www/x` | Ignores base on many join implementations |
| Windows separator | `..\\..\\x` | Traversal on Windows |
| Mixed separator | `..%2f..%2fx` | Decoding after join |
| Unicode dot | `..／` | Normalization differences |
| Trailing dot/space | `x.` | Windows name normalization |
| Long path | `a/../../x` | Normalization order |

Links:

- **Symlink entry.** The archive contains a symlink `link -> /etc` and a file
  `link/passwd`. A naive extractor writes through the link.
- **Hardlink entry.** A hardlink to a file outside the base can expose or
  overwrite it.
- **Pre-existing symlink.** The extraction directory contains a symlink that
  the archive follows.

The bug is the join and the write, not the compression. A `.tar.gz` with a
bad entry name is the same class.

Archive format notes:

- ZIP stores a name per entry; the name is what the extractor joins.
- TAR stores a name and a link target; symlink and hardlink entries are
  first-class.
- 7z and RAR have their own name encodings; the extractor still joins.
- GZIP alone has no names; it is usually wrapped in TAR.
- A nested archive multiplies the paths; extract the inner archive to test.

Link entries:

- A symlink entry has a name and a target. The target can be absolute or
  relative.
- A hardlink entry points to another entry in the archive or to a path.
- Some extractors create links before files; a later file entry can write
  through the link.
- Some extractors follow a pre-existing link in the base directory.

Normalization order is the bypass. The check and the write must use the same
path semantics:

1. Decode the name (URL, Unicode, backslash).
2. Normalize `.` and `..`.
3. Resolve symlinks.
4. Compare the result to the base.
5. Write to the resolved path.

A check that runs before decoding, or on the wrong platform separator, is
bypassable. A check that uses string prefix (`/tmp/base`) without a separator
accepts `/tmp/base-evil`.

Extractor APIs to review:

- Python `zipfile.extractall` sanitizes `..` in current versions; a manual
  `open(join(base, name))` does not.
- Java `ZipInputStream`/`ZipFile` return the name; the caller joins.
- Node `adm-zip` `extractAllTo` joins; check the version.
- Go `archive/zip` returns `File.Name`; `filepath.Join` cleans but can still
  escape with enough `..`.
- `tarfile.extractall` has a filter in Python 3.12+; older code is unsafe.

## Target Signals

- An upload accepts an archive and reports "extracted N files".
- The response includes file paths or a directory listing.
- The server extracts to a webroot, a plugin directory, or a temp path.
- The extractor preserves permissions or links.
- An import feature accepts a theme, a plugin, or a backup.
- The error mentions a path outside the expected directory.

## Probes

Use a test archive and a test directory. Do not write to a production webroot.

| Probe | Entry name | Control | What it proves |
| --- | --- | --- | --- |
| Parent traversal | `../zip-slip.txt` | `zip-slip.txt` | The name escapes the base |
| Deep traversal | `../../../../tmp/x` | `x` | Depth is not limited |
| Absolute path | `/tmp/zip-slip.txt` | relative path | Absolute names are accepted |
| Windows separator | `..\\..\\x` | `x` | Windows normalization |
| Symlink | `link -> /tmp` + `link/x` | regular file | Links are followed |
| Hardlink | hardlink to `/etc/hostname` | copy | Links are preserved |
| Overwrite | `config.json` in an archive | new name | The extractor overwrites |
| Unicode | `..／x` | `x` | Normalization mismatch |

Build the test archive locally; do not download a malicious one. A text file
named `../zip-slip.txt` is enough for the first proof.

Test plan:

1. Create a base directory with a canary file.
2. Build an archive with one benign entry and one traversal entry.
3. Upload and extract.
4. Check the base and the parent for the canary.
5. Try an absolute entry and a symlink entry.
6. Stop at one escape; do not overwrite a real file.

## Payload Variants

```bash
# Build a zip with a traversal entry
python - <<'PY'
import zipfile
with zipfile.ZipFile('/tmp/evil.zip', 'w') as z:
    z.writestr('../zip-slip.txt', 'owned')
PY
```

```bash
# Build a tar with a traversal entry
tar -cf /tmp/evil.tar --transform 's|^|../|' test.txt
```

```text
../zip-slip.txt
../../../../tmp/zip-slip.txt
/tmp/zip-slip.txt
..\..\zip-slip.txt
..%2f..%2fzip-slip.txt
..／zip-slip.txt
```

Symlink archive:

```bash
ln -s /tmp link
zip --symlinks -r /tmp/evil.zip link
```

## Deployment Matrix

| Extractor | Default behavior | Practical difference |
| --- | --- | --- |
| Python `zipfile.extractall` | Sanitizes `..` in modern versions | Older code may join manually |
| Java `ZipInputStream` | No path check | The developer must normalize |
| Node `adm-zip` | No path check in some versions | Check the version |
| Go `archive/zip` | No path check | `filepath.Join` still escapes |
| `tar` | Warns/removes leading `/` | `..` still traverses |
| `unzip` | May strip `../` | Version-dependent |
| 7-Zip | Sanitizes in recent versions | Older builds differ |

## Proof Minimum

A triager accepts this class only with:

1. The archive and the entry name.
2. The extraction request and the target directory.
3. The file written outside the base (path and content).
4. A control archive with a benign entry.
5. The extractor and version, if visible.
6. For a link, the link target and the file written through it.

A file inside the base is not zip slip. Show the escape.

## False-Positive Traps

- **The extractor sanitizes.** A modern `extractall` strips `..`; the control
  stays inside.
- **The name is basenamed.** The extractor uses only the final component.
- **The write fails.** Permissions or a read-only mount block the escape.
- **The archive is rejected.** A validator checks entry names before
  extraction.
- **The path is a symlink inside the base.** A link to a sibling directory is
  not an escape unless it points outside.
- **The test file is in a temp dir.** A write to `/tmp` may be low impact; the
  class is still real.

## Impact Ceiling

This class reaches:

- Arbitrary file write as the process user.
- Overwrite of config, cron, or webroot files.
- Arbitrary file read through a symlink or a hardlink.
- Code execution when the write reaches a webroot, a cron path, or a startup
  script.
- Data loss through overwrite.

It does not always reach RCE. The write path and the process user decide the
ceiling.

Severity depends on the write path. A temp file is low; a config overwrite is
high; a webroot or cron write is critical. State the path, the user, and the
content.

High-value write paths:

- Webroot: a script file executes on request.
- Cron: a job executes on schedule.
- SSH: `authorized_keys` grants access.
- Service config: a restart loads the new config.
- Startup script: the next boot executes it.

## Chains

- **Zip slip -> web shell.** Write a `.php` or `.jsp` into a served directory.
- **Zip slip -> cron.** Write a cron file, then wait for execution.
- **Symlink -> file read.** Link to `/etc`, then read a file through the
  archive.
- **Overwrite -> config change.** Replace a config with a debug or admin
  setting.
- **Hardlink -> data exposure.** Link to a sensitive file and read it after
  extraction.

## Disclosed Anchors

- CWE-22: Improper Limitation of a Pathname to a Restricted Directory.
- CWE-59: Improper Link Resolution Before File Access.
- CWE-409: Improper Handling of Highly Compressed Data (adjacent).
- OWASP File Upload Cheat Sheet: archive extraction and path validation.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Sanitized names.** The extractor normalizes and rejects `..`.
- **Basename only.** The extractor writes to `base/<basename>`.
- **Read-only target.** The process cannot write outside the base.
- **Link policy.** Symlinks and hardlinks are rejected.
- **Archive validation.** A pre-scan rejects absolute or traversal names.
- **Sandbox.** The extractor runs in a container with a read-only root.
- **Link rejection.** The extractor refuses symlink and hardlink entries.
- **Fresh directory.** The base has no pre-existing links to follow.
- **Path prefix check.** The resolved path must start with the base plus a
  separator.
- **Name decoding.** The extractor decodes and normalizes before writing.
- **Entry count.** A file-count cap does not stop a single traversal entry.
- **Read-only filesystem.** The process cannot write outside the base.

## When Not to Use

- The extractor normalizes entry names and rejects links.
- The archive is extracted to a disposable, isolated directory.
- The process has no write permission outside the base.
- The target does not accept archives.
- The program excludes file-write testing.
- The extractor uses a fresh directory with no links and a strict prefix
  check.

## Tooling and Lab Setup

```bash
# Create a traversal zip
python - <<'PY'
import zipfile
with zipfile.ZipFile('/tmp/evil.zip', 'w') as z:
    z.writestr('../zip-slip.txt', 'owned')
PY

# Extract with a naive Python script
python - <<'PY'
import zipfile, os
with zipfile.ZipFile('/tmp/evil.zip') as z:
    for n in z.namelist():
        p = os.path.join('/tmp/base', n)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, 'wb').write(z.read(n))
PY
```

Check `/tmp/zip-slip.txt`. A safe extractor keeps it under `/tmp/base`.

Test matrix:

| Extractor | Safe call | Unsafe call |
| --- | --- | --- |
| Python | `extractall` (3.12+) | manual `join` |
| Java | `normalize` + prefix | `new File(base, name)` |
| Node | `path.resolve` + prefix | `path.join` |
| Go | `filepath.Clean` + prefix | `filepath.Join` |

The same archive can be safe on one extractor and unsafe on another.

## Impact Notes

A zip slip is a file-write primitive. The first question is "as which user?"
A write as `www-data` to a webroot is RCE; a write as a build user to a
workspace is lower. The second is "what can be overwritten?" A config, a cron
entry, or an `authorized_keys` file changes the host.

## Detection Engineering

- An archive entry with `..`, an absolute path, or a backslash.
- A file write outside the extraction directory.
- A symlink or hardlink entry in an uploaded archive.
- A process that writes to a webroot or a cron directory after an upload.
- An extraction error with a path outside the base.
- An archive entry with a link target outside the base.
- A file created in a directory the extractor should not touch.
- An archive with a link entry or an absolute name.

## Remediation

- Normalize the entry name and verify it stays under the base:
  `realpath(join(base, name)).startswith(realpath(base))`.
- Reject absolute names, `..`, and backslashes.
- Reject symlinks and hardlinks unless explicitly needed.
- Extract to a fresh directory with no pre-existing links.
- Run the extractor as a low-privilege user with a read-only root.
- Validate the archive before extraction, not after.
- Reject any entry whose resolved path is outside the base.
- Reject link entries or resolve them only inside the base.
- Extract to a new directory owned by the service user.

## Archive Format Details

ZIP:

- The central directory stores the name; a local header also stores it. A
  mismatch between the two can confuse a validator.
- Backslashes are not separators in the ZIP spec but are on Windows.
- Unicode names can normalize differently on the extractor and the OS.

TAR:

- `PaxHeader` and GNU long-name entries can hide the real path.
- A symlink entry is followed by a file entry with the link name as a prefix.
- An absolute name is often stripped by tar; `..` is not.

## Case Shapes

- **Plugin upload.** A marketplace accepts a zip and extracts it to a plugins
  directory. An entry `../shell.php` writes into the webroot.
- **Backup restore.** A restore feature extracts a tar to `/`. An absolute
  entry overwrites a config.
- **Theme import.** A theme zip contains a symlink to `/etc`; a later entry
  writes through it.
- **CI artifact.** A build job extracts an artifact from an untrusted branch;
  the entry writes to the runner's workspace or home.
- **Package registry.** A package tarball contains a `..` entry; the registry
  extracts it into a shared cache.
- **Backup import.** A tenant imports a backup; the archive writes into
  another tenant's directory.

## Bypass Matrix

| Control | Bypass | Note |
| --- | --- | --- |
| Strips `../` | Use `....//` | Normalization order |
| Blocks absolute | Use a symlink | The link target is outside |
| Basename only | Use a link entry | The link name is benign |
| Rejects `..` | Use a Windows separator | Platform-dependent |
| Read-only base | Write through a pre-existing link | The link points out |

## Operator Checklist

1. Find the archive upload and the extraction path.
2. Build a test archive with `../zip-slip.txt`.
3. Upload and check the base and the parent directory.
4. Try an absolute entry.
5. Try a symlink entry if links are preserved.
6. Record the extractor, version, and target path.
7. Verify the file content and the user.
8. Try one link entry if links are preserved.
9. Confirm the extractor and version before reporting.
