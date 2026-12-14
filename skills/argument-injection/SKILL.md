---
name: argument-injection
category: vulnerabilities
aliases: ["option_injection", "cli_argument_injection", "cwe-88"]
description: Option injection into CLI tools when user input is passed as an argument
depends_on: []
---

# Argument Injection

Argument injection is not shell injection. The application may use a safe
`exec` with an array of arguments, and still pass user input as one argument
that the tool interprets as an option. No semicolon is needed: a value
starting with `-` becomes a flag, and the tool does what the flag says.

## When This Applies

Use this file when any of these are true:

- The server calls `curl`, `wget`, `git`, `ffmpeg`, `convert`, `tar`, `zip`,
  `rsync`, `pdflatex`, or another CLI with user input.
- A URL, filename, repository, or format is passed as an argument.
- The application uses `subprocess` with a list, not `shell=True`, and
  assumes that is safe.
- An import, conversion, preview, or backup feature shells out.
- A webhook or a job runner executes a tool with a user-supplied path.

## Mechanics and Parser Model

The shell is not the issue. The issue is argv:

```python
subprocess.run(["curl", user_url])
```

If `user_url` is `--output=/var/www/shell.php`, curl writes a file. If it is
`-K /tmp/curlrc`, curl reads a config. If it is `file:///etc/passwd`, curl
reads a local file.

The tool's option parser is the interpreter:

| Tool | Dangerous option | Effect |
| --- | --- | --- |
| curl | `-o`, `--output`, `-K`, `--config`, `--upload-file` | File write/read |
| wget | `-O`, `--output-document`, `--post-file` | File write/read |
| git | `--upload-pack`, `-c`, `--exec` | Command execution |
| ffmpeg | `-f`, `-i`, `-y`, `-filter_complex` | File read/write |
| ImageMagick | `-write`, `-profile`, `-label` | File write/read |
| tar | `--checkpoint-action=exec`, `--to-command` | Command execution |
| zip | `-T`, `-TT`, `--unzip-command` | Command execution |
| rsync | `-e`, `--rsh` | Command execution |
| pdflatex | `\input`, `\write18` | File read/write |

A filename beginning with `-` is the classic. A URL beginning with `-` is the
same. The fix is a `--` separator before positional arguments, or a strict
allowlist of schemes and paths.

Argument injection also includes **response files**: `@file` expands
arguments from a file on some tools. And **protocol smuggling**: `file://`,
`gopher://`, `dict://`, `ftp://` can change the tool's behavior.

The argv boundary:

1. The application builds a list or a string.
2. The runtime passes each element as one argv entry (list), or the shell
   splits a string (string).
3. The tool's option parser scans each entry.
4. The first non-option entry is a positional argument, unless `--` was seen.
5. The tool acts on the parsed options.

A list is safe from shell injection and unsafe from option injection. A
string is unsafe from both. The `--` separator is the only portable way to
tell the parser "everything after this is positional"; it must be inserted
by the application, not the user.

Filenames are a special case. A file named `-rf` is valid on disk; a tool
that receives it as `argv[1]` sees an option. The fix is to prefix `./` or to
insert `--`. Both must happen after validation, not before.

Why scanners miss it: the payload contains no shell metacharacters. A WAF
that looks for `;`, `|`, `$()`, or backticks sees a normal URL. A SAST rule
that flags `shell=True` sees a list and passes. The only reliable check is to
follow the user value to the tool's argv and ask which options it can become.

Argument splitting is a variant. A wrapper that passes a single string to a
shell splits on spaces, so `--output=/tmp/x` works without a shell
metacharacter. A wrapper that passes a list does not split, but still lets
the tool parse the value as an option. Both paths need the `--` separator.

## Target Signals

- The feature shells out: preview, convert, download, clone, archive,
  backup, scan.
- Error text names a CLI tool or a usage message.
- The input is a URL, a filename, a repository, or a format.
- The application accepts a URL and fetches it server-side.
- A file name is echoed in a download or a preview.
- The stack has `subprocess`, `Runtime.exec`, `child_process`, or a shell
  wrapper.

## Probes

Use a test tool and a test path. Do not write to a production webroot.

| Probe | Input | Control | What it proves |
| --- | --- | --- | --- |
| Option injection | `--output=/tmp/x` | a normal URL | The value is parsed as an option |
| Short option | `-o /tmp/x` | normal | Short flags work |
| Config read | `-K /tmp/curlrc` | normal | The tool reads a config |
| Protocol | `file:///etc/passwd` | `https://...` | The tool reads a local file |
| Command | `--upload-pack=id` | normal repo | The tool executes a command |
| Filename dash | `-file.txt` | `./-file.txt` | The filename becomes an option |
| Response file | `@/tmp/args` | normal | Arguments expand from a file |
| Write | `-write /tmp/x` | normal image | The tool writes a file |

A normal error or a usage message proves the option reached the parser. A
file write or a command output proves the ceiling.

Test plan:

1. Identify the tool and the argument.
2. Send `--help`; a usage change proves the parser sees the value.
3. Send `--output=/tmp/x`; check the path.
4. Try a `file://` value for a URL field.
5. Try the tool-specific command option.
6. Stop at one effect; do not write to production.

## Payload Variants

```text
--output=/tmp/owned
-o /tmp/owned
-K /tmp/curlrc
--config=/tmp/curlrc
--upload-file=/etc/passwd
file:///etc/passwd
gopher://127.0.0.1:6379/_INFO
dict://127.0.0.1:11211/stat
--upload-pack=id
-c core.sshCommand=id
--checkpoint-action=exec=id
--to-command=id
-T -TT 'sh #'
-e 'sh -c id'
```

Filename and response:

```text
-file.txt
--help
@/tmp/args
```

## Tool-Specific Escalation

Curl:

- `--output` / `-o` writes a file.
- `--config` / `-K` reads a config; the config can add URLs and outputs.
- `--upload-file` / `-T` uploads a local file.
- `file://` reads a local file.
- `gopher://` and `dict://` can speak to internal services.

Git:

- `--upload-pack` runs a command on the remote side.
- `-c core.sshCommand=...` changes the SSH command.
- `--exec` on some subcommands.

Tar:

- `--checkpoint-action=exec=...` runs a command at a checkpoint.
- `--to-command=...` pipes extracted files to a command.
- `--use-compress-program=...` runs a compressor.

Zip:

- `-T` / `-TT` test the archive with a command.
- `--unzip-command` on some builds.

ImageMagick / ffmpeg:

- `-write` writes a file.
- `-profile` reads a file.
- `-i` with a protocol reads a URL or a device.
- `-f` selects a format; a crafted format can write.

rsync:

- `-e` / `--rsh` runs a remote shell command.

## Deployment Matrix

| Stack | Behavior | Practical difference |
| --- | --- | --- |
| Python `subprocess` list | No shell, still option injection | `--` is required |
| Node `child_process.spawn` | Same | No shell, argv still parsed |
| Java `ProcessBuilder` | Same | No shell, argv still parsed |
| Go `exec.Command` | Same | No shell, argv still parsed |
| Shell `system` | Command injection too | Both classes apply |
| Library (libcurl) | Options set in code | Not argument injection |

## Proof Minimum

A triager accepts this class only with:

1. The exact request and the field that becomes an argument.
2. A control request with a benign value.
3. The tool behavior: file write, file read, command output, or a callback.
4. The tool and version, if visible.
5. The argv shape, if the code is available.
6. For a write, the path and the content.

A usage error is not proof. Show the effect the option produced.

Blind and error-based:

- A usage message proves the option reached the parser.
- A file write can be detected by requesting the written path.
- A command can call back to a collector.
- A file read can be inferred from a change in output size or an error.
- A protocol request can be observed at the target service.

## False-Positive Traps

- **The tool uses `--`.** A separator before positional args prevents option
  injection.
- **The value is allowlisted.** A scheme or path allowlist rejects the
  payload.
- **The tool is a library.** No argv; the option is set in code.
- **The write is sandboxed.** A tmp path with no execution is lower impact.
- **The tool rejects the option.** A version-specific flag may not exist.
- **The input is quoted for the shell.** Quoting helps shell injection, not
  argv injection.

## Impact Ceiling

This class reaches:

- File write to a path the process can write.
- File read through a protocol or a config option.
- Command execution through a tool feature (`--upload-pack`, `-e`,
  `--checkpoint-action`).
- SSRF through the tool's URL fetcher.
- Data exfiltration through an output file.

It does not always reach RCE. The tool's features decide the ceiling; a
write to a webroot or a cron path is the chain to execution.

Severity depends on the tool and the write path. A usage error is
informational; a temp file write is medium; a webroot write or a command is
critical. State the tool, the option, and the effect.

Blast radius:

- A write to `/tmp` is usually low; a write to a served directory is high.
- A read of a public file is low; a read of a config is high.
- A command runs as the service user; the role decides the pivot.
- An SSRF can reach metadata or an internal admin service.

## Chains

- **Curl write -> web shell.** Write a PHP file, then request it.
- **Git upload-pack -> command.** Execute a command through the hook.
- **Tar checkpoint -> command.** Execute a command during extraction.
- **File read -> secret use.** Read a config, then use the key.
- **SSRF -> metadata.** Fetch an internal metadata endpoint.

## Disclosed Anchors

- CWE-88: Improper Neutralization of Argument Delimiters in a Command.
- CWE-78: OS Command Injection.
- CWE-918: Server-Side Request Forgery.
- OWASP Command Injection: argument injection and `--` separation.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **`--` separator.** The input is positional; options are not parsed.
- **Allowlist.** Only `https` URLs or safe filenames are accepted.
- **Library.** The tool is called through an API, not argv.
- **Sandbox.** The process cannot write outside a temp directory.
- **Option removed.** The tool version does not support the flag.
- **WAF.** The payload is blocked before the tool.
- **Argument parser.** The wrapper splits the value or rejects a leading
  dash.
- **File permissions.** The process user cannot write the target path.
- **Tool version.** The flag is removed or renamed.
- **Argument allowlist.** The wrapper accepts only known-safe options.
- **Path canonicalization.** A write outside the temp dir is rejected.

## When Not to Use

- The tool is called through a library, not argv.
- The input is validated against a strict allowlist.
- The process runs in a sandbox with no write or network.
- The target has no CLI wrapper.
- The program excludes command or file-write testing.
- The tool is called through a library with no argv.
- The argument is a fixed enum or a server-generated path.

## Case Shapes

- **Image converter.** A user uploads an image and chooses a format. The
  server calls `convert input -write /var/www/x`. The format value becomes an
  option.
- **Repository import.** A user provides a Git URL. The server runs
  `git clone <url>`. A URL starting with `--upload-pack=` runs a command.
- **URL preview.** A user submits a URL; the server runs `curl <url>`. A
  `file://` URL reads a local file; `-o` writes one.
- **Archive import.** A user uploads a tar; the server runs `tar -xf <file>`.
  A filename starting with `--checkpoint-action` executes a command.
- **PDF build.** A user provides a template path; the server runs
  `pdflatex <path>`. A path beginning with `\input` reads a file.

## Bypass Matrix

| Control | Bypass | Note |
| --- | --- | --- |
| Blocks `-` at start | Use a URL with a scheme | `file://` is not a dash |
| Strips `--` | Use a short option | `-o` |
| Allowlists `http` | Use a redirect to `file://` | Tool-dependent |
| Quotes the value | Quoting does not affect argv | The tool still parses it |
| Uses a list | The list still passes options | `--` is required |
| Blocks a flag | Use another flag with the same effect | Tool features vary |

## Tooling and Lab Setup

```bash
# curl: prove option injection locally
curl --output=/tmp/x file:///etc/hostname

# git: check the upload-pack option
git clone --upload-pack=id /tmp/repo

# tar: checkpoint action
tar --checkpoint=1 --checkpoint-action=exec=id -xf test.tar

# python argv
python -c "import subprocess; subprocess.run(['curl', '--output=/tmp/x', 'file:///etc/hostname'])"
```

Build a wrapper that mirrors the target's argv and test each tool version.
The same flag may be removed or renamed.

Version matrix:

| Tool | Flag | Notes |
| --- | --- | --- |
| curl 7.x | `-o`, `-K`, `--upload-file` | Stable across versions |
| git 2.x | `--upload-pack` | Subcommand-dependent |
| tar 1.3x | `--checkpoint-action` | GNU tar only |
| zip 3.x | `-T`, `-TT` | Build-dependent |
| ImageMagick 6/7 | `-write`, `-profile` | Policy may block |

Record the version; a flag that works on one build may be absent on another.

## Detection Engineering

- A process command line with a user-controlled value starting with `-`.
- A file write in a directory the service normally does not write.
- A network request to a `file://`, `gopher://`, or `dict://` scheme.
- A tool usage error correlated with a user request.
- A child process spawned by a web worker.
- A tool process with a URL scheme other than HTTPS.
- A command line that contains a path outside the working directory.

## Remediation Details

- Insert `--` before positional arguments; do not let the user control it.
- Normalize filenames: reject a leading `-` or prefix `./`.
- Allowlist URL schemes; reject `file`, `gopher`, `dict`, and `ftp` unless
  required.
- Prefer a library over a CLI; if a CLI is required, use a wrapper that
  validates the arguments.
- Run the tool with a read-only filesystem and no network unless the task
  needs them.
- Log the tool, the arguments, and the exit code.

## Remediation

- Put `--` before positional arguments.
- Allowlist schemes, paths, and formats.
- Prefer a library over a CLI.
- Run the tool in a sandbox with a read-only filesystem and no network.
- Validate filenames and strip leading dashes.

## Operator Checklist

1. Identify the tool and the user-controlled argument.
2. Send `--help` or `--output=/tmp/x`; check the behavior.
3. Try a protocol value (`file://`, `gopher://`).
4. Test the tool-specific command option.
5. Record the tool version and the exact argv.
6. Stop at a file write or a read; do not target a production path.
7. Record the exact argv and the tool version.
8. Confirm the effect with a second request.
