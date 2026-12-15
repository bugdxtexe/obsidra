---
name: upload-handler-enumeration
category: methodology
description: Enumerate every file-accepting handler in a source tree per framework, audit the six-step validation chain, prove a bypass non-destructively, and write one atomic fact or finding per handler
depends_on: []
---

# Upload Handler Enumeration

An upload bug is decided in the handler, not in the payload. The same `shell.php` body is harmless behind a complete validation chain and fatal behind a partial one, so the high-value question is not "what payload works" but "which handler, at which route, with which checks missing". This skill answers that from the source tree: enumerate every file-accepting entry point per framework, resolve each to a handler record, audit the six-step validation chain, prove the gap without causing harm, and write one atomic result per handler.

`insecure-file-uploads` is the class skill: payload matrices, parser CVEs, storage attacks, and dynamic technique live there. Use this skill to produce the candidate list and the per-handler evidence that tells the class skill what to test.

## When to Use

- Source access: repository, decompiled client or appliance, unpacked firmware with readable code, or a dependency's source.
- Before dynamic upload probing, so payload work targets a handler known to lack a check.
- A report or scanner claims "insecure upload" and you must identify which handler it means.
- A code review asks whether a specific endpoint's upload path is safe.

Not applicable with no source and no readable client/server code: mark `not_applicable` and go straight to `insecure-file-uploads` with black-box probes.

## What Counts as a Handler

A handler is any code that accepts attacker-supplied bytes, an attacker-chosen name, or an attacker-supplied storage grant. Multipart parsing is only the most obvious shape. Enumerate all of these:

| Shape | Examples | Why it belongs |
|---|---|---|
| Multipart parse | `request.files`, `IFormFile`, `MultipartFile`, `c.FormFile` | Direct file write |
| Raw body write | `PUT /avatar` with `application/octet-stream`, `request.body` to disk | No multipart parser in the path |
| Embedded payload | Base64 field, JSON string, data URL, XML `<binary>` | Bypasses multipart-only middleware and body scanners |
| Upload grant | S3 presigned POST/PUT, GCS signed URL, Azure SAS, Active Storage direct upload | Attacker writes to storage without the app writing bytes |
| Resumable session | tus create/append/finalize, S3 multipart create/complete, GCS resumable | Metadata and type can change between init and finalize |
| Import / restore | ZIP, TAR, CSV, SQL dump, config bundle, plugin/theme package | Extraction or deserialization is the real sink |
| Remote fetch | "import from URL", `remote_<field>_url=`, image-from-URL | Server fetches attacker-controlled content and stores it |
| Object write via SDK | `PutObject`, `Storage.put`, `upload_stream`, `bucket.upload` | Storage call may exist without any route-level upload check |

If you grep only for `multipart/form-data`, you will miss half the list.

## Step 1: Enumerate by Framework

Run from the repository root. The patterns find candidates, not conclusions; each hit goes to Step 2.

### Python

```bash
# FastAPI / Starlette
grep -rEn 'UploadFile|File\(|files: *List\[UploadFile\]|request\.form\(|request\.stream\(' --include='*.py' .
# Flask / Quart
grep -rEn 'request\.files|FileStorage|save\(.*request\.files|Flask-Reuploaded' --include='*.py' .
# Django / DRF
grep -rEn 'request\.FILES|UploadedFile|FileField|ImageField|MultiPartParser|FileUploadParser|default_storage|FileSystemStorage' --include='*.py' .
# Processing and archive sinks
grep -rEn 'Image\.open|PIL|zipfile|tarfile|extractall|unpack_archive|subprocess|os\.system|remote_.*_url' --include='*.py' .
```

### JavaScript / TypeScript

```bash
# Express and friends
grep -rEn 'multer|formidable|busboy|multiparty|express-fileupload|\.mv\(|diskStorage|memoryStorage' --include='*.js' --include='*.ts' --include='*.mjs' .
# Web-API runtimes: Next.js route handlers, Remix, Hono, Workers
grep -rEn 'formData\(\)|await request\.arrayBuffer|createReadStream|\.arrayBuffer\(\)' --include='*.js' --include='*.ts' --include='*.tsx' .
# NestJS
grep -rEn 'FileInterceptor|FilesInterceptor|MulterModule|@UploadedFile' --include='*.ts' .
# GraphQL upload spec
grep -rEn 'graphql-upload|Upload scalar|createReadStream' --include='*.js' --include='*.ts' .
```

### Ruby

```bash
grep -rEn 'has_one_attached|has_many_attached|ActiveStorage|direct_upload|mount_uploader|CarrierWave|Shrine|UploadedFile' --include='*.rb' .
grep -rEn 'params\[:[a-z_]+\]\.read|ActionDispatch::Http::UploadedFile' --include='*.rb' .
```

### Java / Kotlin

```bash
grep -rEn 'MultipartFile|MultipartHttpServletRequest|@RequestPart|CommonsMultipartResolver|ServletFileUpload|DiskFileItemFactory|FileCopyUtils' --include='*.java' --include='*.kt' .
```

### .NET

```bash
grep -rEn 'IFormFile|IFormFileCollection|HttpPostedFileBase|Request\.Form\.Files|\[FromForm\]|MultipartBodyLengthLimit|RequestSizeLimit' --include='*.cs' --include='*.cshtml' .
```

### PHP

```bash
grep -rEn '\$_FILES|move_uploaded_file|is_uploaded_file|finfo_file|mime_content_type' --include='*.php' .
grep -rEn 'getClientOriginalExtension|guessExtension|Storage::put|storeAs|wp_handle_upload|wp_check_filetype_and_ext|file_save_upload|ZipArchive' --include='*.php' .
```

### Go

```bash
grep -rEn 'ParseMultipartForm|FormFile\(|MultipartReader|MultipartForm|SaveUploadedFile|os\.Create\(|io\.Copy\(' --include='*.go' .
# Gin / Echo / Fiber / Chi
grep -rEn 'c\.FormFile|FormFile\(|MultipartForm\(\)' --include='*.go' .
```

### Language-independent second pass

```bash
grep -rEn 'multipart/form-data|application/octet-stream|x-amz-signature|X-Goog-Signature|Content-MD5|presign|signedUrl|uploadType=resumable|tus-resumable' \
  --include='*.py' --include='*.js' --include='*.ts' --include='*.rb' --include='*.java' --include='*.go' --include='*.php' --include='*.cs' .
grep -rEn 'archive/zip|tarfile|unzipper|adm-zip|ZipArchive|libarchive|7z|unrar|rarfile' \
  --include='*.py' --include='*.js' --include='*.ts' --include='*.rb' --include='*.java' --include='*.go' --include='*.php' --include='*.cs' .
```

### Exclusions before counting

Drop vendored code (`node_modules/`, `vendor/`, `third_party/`, `*.min.js`), generated files, and test fixtures from the candidate count, but keep a note that they were excluded: a dependency's handler still counts when the dependency is first-party forked or when the target ships it. Grep hits in `tests/`, `spec/`, `fixtures/`, and `examples/` are not reachable production handlers.

## Step 2: Resolve Each Hit to a Handler Record

A grep hit is not a candidate until it is resolved to the route that reaches it. For every hit, fill this record:

```
repo:        which repository or extracted tree
file:line:   the exact hit and the enclosing function
framework:   from Step 1 plus import evidence
route:       HTTP method + path template, and the router file that mounts it
middleware:  auth, tenant scope, rate limit, content-type guard, validator
handler:     function that owns the parse and the write
sink:        the call that persists or processes bytes (write, upload, extract, convert)
validator:   the functions that inspect name, type, size, or content before the sink
storage:     filesystem path/prefix, bucket/key template, database blob
served:      URL/route that returns the file, and the serving headers
```

Resolution rules that decide whether a candidate is real:

- **Route trail**: read the router or controller, not just the handler. An upload function with no mounted route is dead code; record it as unreachable, not vulnerable.
- **Middleware trail**: read the middleware chain to find auth and validation applied before the handler. A per-handler check is not the only check; a global validator is a real control and belongs in the record.
- **Sink trail**: follow the handler's first argument or return value to the actual write. Parsing a file and discarding it is not a handler. Parsing it, storing it, and serving it back is.
- **Ownership**: first-party code, a vendored fork, or a shipped dependency. Ownership decides whether the finding is reportable and who fixes it.
- **Duplicates**: the same handler is often reachable by several routes (REST alias, admin route, mobile route). One handler record lists all routes; do not count it once per route.

Dedup key for the candidate list: `(repo, handler function, sink call)`. Only after dedup does the audit begin.

## Step 3: The Six-Step Validation Chain

Audit every handler against all six steps in this order. The order matters: an early gap often makes later checks irrelevant, and a later gap can re-open a step that looked closed.

### 1. Extension and type decision

What decides the stored name or the accepted type?

- Allowlist (`endswith((...))`, `ALLOWED_EXTENSIONS`, `extension_allowlist`, `[FileExtensions]`) is the only strong form.
- Denylist (`.php`, `.exe`) is bypassable by definition: alternate executable extensions, case, double extension, trailing dot/space, null byte in old runtimes.
- Mime check from the header (`file.content_type`, `file.mimetype`, `getMimeType()`) is attacker-controlled and is not a type check.
- Client-side-only validation (`accept=` on the input, JS extension check) is not a control on the server.
- Where is the decision applied: before the write, inside a storage driver, or not at all? A check whose result is not used is absent.

Evidence to record: the deciding expression, the allowlist contents, and whether the stored name is derived from the client name or generated.

### 2. Content verification against real bytes

Does the server inspect the content, and does the inspection match what the app will later do with the file?

- Magic-byte sniff (`magic.from_buffer`, `finfo_file`, `file-type`, `marcel`, `tika`, `http.DetectContentType`, `Image.open(...).verify()`) is a content check.
- Decode validation (open and fully decode the image) is stronger than a header sniff.
- The check must be on the bytes that are stored, not on the request part's declared type.
- If the file is re-encoded, the re-encoder is the real validation; an original that passes decode can still be a polyglot for a downstream consumer.

Evidence to record: the inspection call, whether it runs before or after storage, and what happens on failure (reject, strip, log only).

### 3. Size and resource limits

Which limits exist, and at which layer?

- Per-file (`MAX_CONTENT_LENGTH`, `maxFileSize`, `max-file-size`, `MultipartBodyLengthLimit`, `[RequestSizeLimit]`, `limits.fileSize`).
- Per-request (cumulative multipart body, number of files, number of form fields).
- Resource limits that size does not cover: image dimensions (decompression bomb), archive entry count and expanded ratio, nesting depth, parser time and memory.
- Proxy and CDN limits are real controls but may differ from the app's: record which layer is authoritative for the deployed path.

Evidence to record: the limit, the layer, and the handling of an over-limit request (reject vs truncate vs ignore). "No app limit" plus a proxy limit is not a finding.

### 4. Filename and path handling

How does the client name become a storage path?

- Safe: generated name (UUID/hash), `secure_filename`, `get_valid_filename`, `sanitize_file_name`, `basename` plus allowlist character check, Rails generated key, Go `filepath.Base` applied by `mime/multipart`.
- Unsafe: string concatenation with the client name, `os.path.join(upload_dir, filename)`, `path.join(base, file.originalname)`, user-controlled subdirectory, Windows separators, null bytes, traversal after normalization, Unicode dot leaders.
- Normalization order matters: check after decoding, after Unicode normalization, and after the point where the extension is re-derived. A filter that runs before normalization is bypassed by the normalization itself.

Evidence to record: the exact expression that builds the stored path, and whether a generated name makes the client name inert.

### 5. Storage destination and serving behavior

Where does the file land, and what can request it back?

- Destination inside a web root or a static route -> reachable over HTTP.
- Object storage key and ACL: public-read, bucket policy, predictable key, cross-tenant prefix.
- Serving headers: `Content-Type`, `Content-Disposition` (`inline` vs `attachment`), `X-Content-Type-Options: nosniff`, CSP, `sandbox`.
- Origin topology: same origin as the app (cookies and JS context shared), CDN domain, separate cookieless domain.
- Download authorization: does fetching the returned URL require the same auth as the app? A randomized URL is not an authorization check.

Evidence to record: storage path template, retrieval route, and every serving header that decides whether content renders or downloads.

### 6. Post-upload processing

Every parser or converter that touches the file is a new attack surface, and a new place where input reaches a subprocess or a filesystem.

- Image: Pillow, ImageMagick/GraphicsMagick, libvips/sharp, GD, ffmpeg, exiftool.
- Document: PDF engines (Ghostscript, poppler, pdf.js), LibreOffice headless, pandoc, docx/xlsx/openpyxl, mammoth.
- Archive: zipfile, tarfile with `extractall`, `unzip`, `unzipper`, `adm-zip`, `ZipArchive`, 7z, unrar.
- Subprocess invocation with a filename or user-controlled option: `subprocess`/`os.system`/`exec`/`Runtime.exec`/`child_process` plus a path or argument derived from the upload.
- Remote fetch during processing: thumbnailers and importers that resolve URLs from metadata (`remote_url`, SVG `xlink:href`, HLS playlists, OOXML external relationships).

Evidence to record: parser and version from the lockfile or vendored source, whether the file's name or content reaches a command line, and whether the parser runs in the request path, a worker, or a sandbox.

## Cross-Cutting Checks That Decide Severity

These are not part of the six steps, but they decide whether a gap is a finding and how bad it is:

- **Authorization**: who may call the handler, and may they write into another tenant's or user's namespace? Check the handler's owner parameter against the authenticated principal.
- **Retrieval authorization**: is the returned URL or id bound to the uploader? A predictable id or public bucket turns an upload into cross-tenant read.
- **Quota and accounting**: storage and request counters that can be bypassed by alternate upload shapes (chunked, resumable, direct-to-cloud) are business-logic findings.
- **TOCTOU / quarantine**: if files are scanned or validated asynchronously, can the file be served before the scan, or swapped after it?
- **Compensation**: if validation fails after storage, is the file deleted, or does a rejected upload remain readable?

## Step 4: Prove a Bypass Without Harm

The goal is to prove the control is absent, not to prove a weapon works. Climb only as far as the report needs, and stop at the first level that establishes the claim.

| Level | Proof | Allowed when |
|---|---|---|
| L0 | Code path: the check is absent, the sink is reachable | Code access; report as code-level evidence, not behavior |
| L1 | Inert marker accepted: unique text file with the disallowed-but-inert extension or declared type is stored | Default for production testing |
| L2 | Behavior: fetch the stored artifact and record its type, disposition, and whether the marker renders | L1 succeeded and the artifact is fetchable |
| L3 | Exploit-equivalent: a payload that reaches code execution, SSRF, or cross-tenant read | Lab copy, or explicit program permission; never production |

Rules that keep the proof safe:

- **Unique marker**: every probe body carries a random marker you generate, so the stored artifact is unmistakably yours and cleanup is verifiable.
- **Inert payload**: text, not script; an image header plus marker, not a webshell; `.svg` with text content, not `onload`; a `.txt` with the traversal filename, not a file written outside the directory.
- **No destructive writes**: do not overwrite existing files, do not target filenames that may collide (`index.html`, `web.config`, `.htaccess`), do not write into another user's namespace.
- **No external callbacks**: an out-of-band interaction must be authorized by the program; a canary in your own infrastructure is not automatically in scope.
- **Bounded resource probes**: for size limits, exceed the app's limit by a small margin. Do not send decompression bombs, large archives, or concurrency floods to production.
- **Stop at first proof**: once L1 shows the check is missing, do not escalate to a working payload on production to make the report prettier.
- **Clean up**: delete the artifact when the API allows it and record the marker, the URL, and the cleanup result in the evidence.

What can be proven without harm, per step:

| Step | Safe proof | Do not do |
|---|---|---|
| Extension | Inert file with a disallowed extension is stored and fetchable | Upload a server-executable payload |
| Content type | Header declares one type, body is marker text; observe what the server stores and serves | Rely on a 200 alone; fetch the artifact |
| Size | Request slightly over the app limit; observe rejection or acceptance | Huge body, zip bomb, repeated flood |
| Filename | Traversal-shaped name that the app rejects or renames; in a lab, a marker written to a controlled directory | Write outside the upload directory in production |
| Storage/serving | Fetch the artifact; record serving headers and origin | Access another user's artifact |
| Processing | Fingerprint parser version; in a lab, craft the minimal trigger | Trigger a parser CVE on production |

## Step 5: Evidence Bar

A chain gap is a claim; the claim must be able to survive "how do you know?". Capture the minimum set below and label the strength honestly.

| Claim | Minimum evidence |
|---|---|
| Handler is reachable | route mount, method, and a control request that reaches it (status and body excerpt) |
| Step is missing | the exact code location and the expression that should have enforced it, or the observed stored artifact |
| Bypass succeeds | raw request, response status, stored artifact URL, marker match in the fetched body |
| Serving is unsafe | fetched response headers: `Content-Type`, `Content-Disposition`, `X-Content-Type-Options`, web origin |
| Parser is affected | version from lockfile/SBOM and the vulnerable path; behavior only if demonstrated |
| Impact is cross-user | two principals, the same artifact, and the authorization result for each |

Rules:

- A source grep alone is L0 evidence. It supports a code-level finding, not a demonstrated bypass.
- A 200 response to an upload is not proof of storage; fetch the artifact or read the storage write in logs.
- A version string is not proof of a vulnerable parser; check the code path and the reachable feature.
- Label confidence `observed` only when the artifact or response was directly seen; otherwise `inferred`.
- Write one fact per audited handler, merging the six steps into a single record. The fact's `evidence` is the one command plus the one or two lines that prove it; the detail holds the full step table.

## Step 6: False-Positive Traps

| Trap | Why it looks like a bug | How to disprove |
|---|---|---|
| Grep hit is dead or test code | Pattern matches `tests/`, fixtures, or an unmounted function | Resolve the route; no mount means not reachable |
| Global control applies | Handler omits a check, but middleware or a validator enforces it | Read the middleware chain and the framework config |
| Framework sanitizes the name | `secure_filename`, Rails generated key, Go `filepath.Base`, Django storage rename | Trace the stored path, not the client filename |
| Proxy enforces the limit | No app size check, but nginx/CDN rejects large bodies | Test through the deployed path and record which layer rejects |
| Serving is safe by header | Content is stored, but `attachment` plus `nosniff` prevents rendering | Fetch the artifact and read the headers; check the CSP and origin |
| Upload directory cannot execute | `.php` uploads land where the server never runs PHP | Read the server config (`security.limit_extensions`, location block) |
| Parser is patched in this build | Version in `package.json` differs from the resolved lock or vendored copy | Check the lockfile, image, or runtime, not the manifest range |
| Feature is disabled | Parser or import path exists but a flag, module, or plan gate disables it | Find the flag default and the deployed config |
| Same-origin assumption is wrong | Files are on a separate cookieless or CDN origin | Read the returned URL and its cookie scope |
| Tenant isolation reduces impact | The gap only affects the attacker's own data | Test with a second principal and compare |
| Dependency, not first-party | The vulnerable parse is in a library the target does not control | Establish ownership; report to the right party |
| Admin-only path | The handler is powerful but intended for admins | Still record; impact depends on the auth model, not the label |

If a trap cannot be resolved from code, mark the item `blocked` with the missing evidence, not `vulnerable`.

## Step 7: Dedup and Grouping

One atomic finding is the unit a maintainer can fix in one change.

- **Identity tuple**: `(repo, handler function, sink call, gap set)`. Two routes that reach the same handler are one finding, listing the routes.
- **Shared helper**: if the missing check is in a shared validator or storage helper, the root cause is the helper; file one finding that lists every handler calling it, rather than one per caller.
- **Copy-paste code**: if the same logic is duplicated per handler, each handler is a separate root cause and a separate finding; the first is the lead, the duplicates are variants.
- **Multiple gaps in one handler**: one finding with a step table, not one finding per step. The fix is one handler change.
- **Same gap in another product or environment**: a separate finding only when it is a separate deployment with separate ownership.
- **Variants across parameters** (e.g. avatar vs banner) are separate only if they have different code paths; check the handler record before splitting.
- **Cap the list**: rank handlers by reachable impact (public, unauthenticated, cross-tenant, served inline) and stop after the top few. Twenty low-impact findings bury the one that matters and invite duplicates.
- Before filing, check the existing finding store and run `duplicate-convergence` on the identity tuple.

## Step 8: Write-Back and Handoff

Write the audit into the platform, then hand the exploitation work to the class skill.

- `record_fact` per handler: summary names the route and the missing step; detail holds the six-step table and the evidence; `evidence` is the one proving line; `confidence` is `observed` or `inferred`; `asset_ids` names the endpoint asset when one is registered.
- `report_finding` only when the evidence bar is met. Include `vulnclass`, `severity`, `summary`, `description` (root cause), `impact` (demonstrated, quantified), `remediation`, `evidence`, and `traffic_refs` for the raw request/response pair. Do not file a code-level suspicion as a finding; record it as a fact and state what would prove it.
- `insert_assets` the endpoint when the handler is reachable over HTTP and no endpoint asset exists yet; an upload endpoint that is not registered cannot be dispatched or counted.
- Hand off by name:
  - `insecure-file-uploads` for payload matrices, parser CVEs, and serving attacks once the handler is identified.
  - `path-traversal-lfi-rfi` when the gap is filename or extraction traversal.
  - `rce` when a parser or subprocess path can execute code.
  - `xss` when a stored artifact is served inline on the app origin.
  - `ssrf` when processing or remote-import reaches a URL.
  - `idor` when the upload or retrieval endpoint accepts another principal's object.
  - `business-logic` and `invariant-extraction` for quota, accounting, and scan-state abuse.
  - `race-conditions` for TOCTOU between validation and serving.
  - `source-aware-sast` for a systematic rules-based sweep after the manual enumeration.
  - `duplicate-convergence` when the same handler class recurs across the program.

## Exit Criteria

- Every file-accepting entry point in scope is either resolved to a handler record or recorded as excluded with the reason.
- Every handler records all six steps plus the cross-cutting checks that decide severity.
- Each record has a dedup key and a route trail, so two routes do not become two findings.
- Each confirmed gap has evidence at its level (L0-L3) and a labeled confidence.
- Unsafe probes ran only at the level they needed, with markers, cleanup, and no destructive writes.
- Results are written as facts; a finding exists only where the evidence bar was met.
