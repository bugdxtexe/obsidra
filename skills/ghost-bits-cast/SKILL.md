---
name: ghost-bits-cast
category: vulnerabilities
description: "Ghost Bits / Cast Attack: Java char-to-byte narrowing, where a Unicode character whose low 8 bits carry a blocked ASCII byte passes a filter or WAF, then a (byte) cast, ByteArrayOutputStream.write, or DataOutputStream.writeBytes emits that byte at a file, header, SQL, or SMTP sink"
depends_on: []
---

# Ghost Bits / Cast Attack

Java `char` is 16 bits; HTTP, SMTP, Redis RESP, file names, and raw byte streams are 8-bit. Code that bridges the two with a cast instead of a charset encoder keeps only the low byte of each character. The discarded high byte is the ghost bit, and the attacker who picks the character also picks which ASCII byte survives.

The primitive: to smuggle a target byte `T`, pick a high byte `k` in `0x01..0xFF` and send the BMP character `chr((k << 8) | T)`. A filter that matches ASCII signatures sees a harmless Unicode character. A legacy `(byte) ch`, `OutputStream.write(ch)`, or `DataOutputStream.writeBytes(s)` after the check emits `T`. Test this class on JVM backends where a filter or WAF and a narrowing writer both sit on the same input path.

## When This Class Applies

All four conditions must hold. Check them in this order and stop at the first failure.

| Condition | How to check | If false |
|-----------|--------------|----------|
| JVM backend | `Server: Apache-Coyote`, `JSESSIONID`, Spring whitelabel error pages, stack traces with `java.` or `javax.`, `.do` / `.action` routes | Not this class. Kotlin, Scala, and Clojure on the JVM still call the same Java I/O APIs, so JVM is the right bar, not Java source |
| A filter, WAF, or app allowlist blocks the literal payload | Send the literal attack and record the block. A WAF block page, 403, or app error is the trigger | No filter, no need to hide anything. Use the literal payload |
| The filtered value reaches the app as a Java `String` | The input is a JSON body, UTF-8 form field, URL-decoded query or path, RFC 2231 `filename*`, XML text, or a mail field | Bytes that never reach the string layer cannot be narrowed. Raw header bytes decoded as ISO-8859-1 do not become the character you chose |
| A narrowing writer runs after the validation | Grep the source if you have it, or run the differential test below. The writer must be reachable from the filtered value | Correct code uses an explicit charset encoder and does not narrow. A Java stack is not sufficient by itself |

The common false start is a Java backend behind a WAF where the input is percent-decoded to bytes and passed to a correct UTF-8 encoder. Nothing narrows, the Unicode character stays Unicode, and every candidate looks the same.

## The Primitive

The language makes the narrowing explicit. JLS 5.1.3: a narrowing conversion of `char` to an integral type discards all but the `n` lowest-order bits, where `n` is the width of the target type. For `byte`, the high eight bits of the 16-bit code unit are gone. The byte written to the wire is `char & 0xFF` and nothing else.

```
target byte T = 0x6A ('j')
pick k = 0x96
char = chr((0x96 << 8) | 0x6A) = chr(0x966A) = U+966A (陪)
```

Two views of the same request:

```
filter view:  filename = "shell.陪sp"     no ".jsp" signature, allow
byte view:    filename = "shell.jsp"      servlet container writes a JSP
```

The boundary breaks at the moment the two views disagree. In a test, the two views are the WAF or allowlist that accepts the request and the sink that acts on the narrowed byte.

Candidate math: `k` gives 255 values, but the range `0xD8..0xDF` produces UTF-16 surrogates, which a UTF-8 decoder replaces with U+FFFD before the sink, so drop those. Unassigned code points and characters with a compatibility decomposition are also weak choices when the stack normalizes. For a typical target byte the usable set is still above 200 candidates. Rotate `k` per request so a signature that learns one character does not learn the technique.

One character carries one byte. Hiding a 20-byte ASCII token means 20 ghost characters and roughly 2 to 3 UTF-8 bytes per character, so payloads grow 2x to 3x. Check body and header size limits before building a long payload.

## Where Narrowing Happens

These are the writers to grep for and the ones to reach in a differential test. The JDK writers are documented to keep only the low 8 bits, which is what makes the behavior a property of the API, not of a particular framework.

| Pattern | Effect | Notes |
|---------|--------|-------|
| `byte b = (byte) ch;` | High 8 bits discarded | The classic form. Also appears as `(byte) chars[i]` |
| `int v = ch & 0xFF;` or `ch & 255` | Low byte only | Often used before storing into `byte[]` |
| `out.write(ch)` where `out` is `OutputStream` or `ByteArrayOutputStream` | Writes the low 8 bits of the `int` | Common in `while ((ch = reader.read()) >= 0) out.write(ch);` copy loops |
| `dos.writeBytes(s)` on `DataOutputStream` | Each `char` is written by discarding its high eight bits | Javadoc states it directly |
| `raf.writeBytes(s)` on `RandomAccessFile` | Same semantics as `writeBytes` | Old file and socket code |
| `s.getBytes(srcBegin, srcEnd, dst, dstBegin)` on `String` | Each byte receives the 8 low-order bits of the character | Deprecated API still present in legacy code |
| `new StringBufferInputStream(s)` | Byte stream backed by a `String`, low 8 bits per character | Deprecated; appears in old parsers |
| `buf.append(chars, off, len)` where `chars` is `char[]` | Internal `(byte) chars[i]` cast | Seen in old Apache HttpCore `ByteArrayBuffer`; see HTTPCLIENT-1974 below |

Correct bridges, which are not sinks: `s.getBytes(StandardCharsets.UTF_8)`, `OutputStreamWriter` with an explicit charset, `PrintWriter` with an explicit charset, and `CharsetEncoder`. `DataOutputStream.writeChars` writes both bytes of each `char` and `writeUTF` writes modified UTF-8, so neither is the narrowing primitive; they have their own quirks but do not discard the high byte the way `writeBytes` does.

Source-audit starts, then triage by reachability:

```bash
grep -RnE '\(byte\)\s*[A-Za-z_]' src/
grep -RnE '&\s*0[xX][fF][fF]|&\s*255' src/
grep -RnE '\.write\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)' src/
grep -RnE 'writeBytes\s*\(|StringBufferInputStream|String\.getBytes\s*\(\s*int' src/
```

The `.write(...)` hit includes correct calls; keep only the calls where the argument is a character read from a `Reader` or a `String` being copied character by character.

## Transport: Getting the Character to the Sink

The ghost character has to arrive in a component that the backend decodes with UTF-8 (or with a declared charset) into a Java `String` before the narrowing site. Most failed tests are transport failures, not patched targets.

Good entry points:

- JSON request bodies. UTF-8 is the default for JSON, and `\uXXXX` escapes also decode to the character. Escapes cost six bytes per character but survive clients that refuse raw non-ASCII.
- Form bodies when the request encoding is UTF-8.
- URL query and path segments, with the UTF-8 bytes percent-encoded. For U+962E (阮) use `%E9%98%AE`; for U+966A (陪) use `%E9%99%AA`. Percent-encoding also avoids container rejection of raw high bytes in the request target.
- `filename*=UTF-8''...` in multipart headers. RFC 2231 defines the value as percent-encoded octets plus a charset, so the decoder reconstructs the character before the filename sink.
- XML text with a UTF-8 declaration, and mail fields built from a decoded body.

Bad entry points:

- Raw request headers and cookies. Servlet containers commonly decode these bytes as ISO-8859-1, the HTTP `obs-text` convention. Raw UTF-8 bytes for 陪 are `E9 99 AA`; decoded as ISO-8859-1 they become three Latin-1 characters U+00E9, U+0099, U+00AA, and a later `(byte)` cast emits `E9 99 AA`, not `0x6A`. The ghost byte never appears. If the target is an outbound header sink, get the character into the `String` through a JSON or form field first, then let the app copy that value into the outbound header.
- A URL charset that is not UTF-8. Tomcat 8 and later default `URIEncoding` to UTF-8; older containers often default the query charset to ISO-8859-1, where the same percent-encoded bytes decode to Latin-1 characters and the ghost byte never appears. JSON and form bodies are usually safer because the application sets the request charset.
- A client that normalizes or re-encodes for you. Check what you actually sent with `curl --trace-ascii`.

Candidate selection:

- Avoid `k` in `0xD8..0xDF` (surrogates).
- Prefer assigned characters with no compatibility decomposition. A normalizing stack turns U+2473 (⑳) into `20` and U+0140 (ŀ) into `l·`; the ghost byte is gone before the sink. NFKC-stable CJK and Latin Extended characters are safe choices. The generator below filters this.
- Prefer letters and ideographs over combining marks, which can attach to a neighbouring character in text processing.
- Rotate `k`. Two different high bytes that produce the same sink behavior are much stronger evidence than one.
- Watch the character class. A WAF or app validator may allow CJK but reject Cyrillic or enclosed alphanumerics, or the reverse. If one class is blocked, move the payload to another component (query to JSON to multipart) and another class.

Reference characters for common bytes. Every row was checked to have the target low byte, an assigned code point, and no NFKC change; any other `k` also works.

| Byte | Meaning | Character | Code point | UTF-8 |
|------|---------|-----------|------------|-------|
| `0x0D` | CR | 瘍 | U+760D | `%E7%98%8D` |
| `0x0A` | LF | 瘊 | U+760A | `%E7%98%8A` |
| `0x20` | space | Ġ | U+0120 | `%C4%A0` |
| `0x22` | `"` | Ģ | U+0122 | `%C4%A2` |
| `0x25` | `%` | 严 | U+4E25 | `%E4%B8%A5` |
| `0x26` | `&` | Ȧ | U+0226 | `%C8%A6` |
| `0x2E` | `.` | 阮 | U+962E | `%E9%98%AE` |
| `0x2F` | `/` | 丯 | U+4E2F | `%E4%B8%AF` |
| `0x3C` | `<` | ȼ | U+023C | `%C8%BC` |
| `0x3E` | `>` | Ⱦ | U+023E | `%C8%BE` |
| `0x40` | `@` | р | U+0440 | `%D1%80` |
| `0x61` | `a` | ᙡ | U+1661 | `%E1%99%A1` |
| `0x63` | `c` | 㹣 | U+3E63 | `%E3%B9%A3` |
| `0x6A` | `j` | 陪 | U+966A | `%E9%99%AA` |
| `0x6C` | `l` | Ŭ | U+016C | `%C5%AC` |
| `0x6E` | `n` | 陮 | U+966E | `%E9%99%AE` |
| `0x73` | `s` | ų | U+0173 | `%C5%B3` |

Generate any other byte with:

```python
import unicodedata

def ghost(target, k):
    c = chr(((k & 0xFF) << 8) | (target & 0xFF))
    if 0xD8 <= (k & 0xFF) <= 0xDF:
        return None
    if unicodedata.category(c) == "Cn":
        return None
    if unicodedata.normalize("NFKC", c) != c:
        return None
    return c
```

## Reported Sinks and Cases

Everything below is a lead, not a finding. Reproduce the sink on the target, identify the component and version, and cite only what the vendor or the public record actually says. Secondary write-ups mix up CVE numbers often enough that a number in a blog is not evidence.

| Case or sink | Reported mechanism | What you can rely on |
|--------------|--------------------|---------------------|
| Apache HttpClient, HTTPCLIENT-1974 | The public JIRA shows `\u560D\u560A` in a header value reaching the wire as CR LF, caused by a `char[]` to `byte[]` copy that casts each character. The reporter demonstrated an injected header and request splitting against a local listener. Maintainers closed it as Invalid because HttpClient is a client library, not a trust boundary | The JIRA is public and the mechanism is shown there. If you report this shape, prove the application trusts attacker-controlled header values and that the injected line reaches a service that acts on it |
| Tomcat multipart `filename*` | The research reports the RFC 2231 filename path narrowing the decoded character to its low byte, so `filename*=UTF-8''shell.%E9%99%AAsp` is stored as `shell.jsp` after decoding | Test only upload endpoints where the extension filter reads the header string. Show the stored name and the file content, not just a 200 |
| Apache Commons BCEL ClassLoader | The research reports a `JavaReader` to `ByteArrayOutputStream` loop that writes each character through the narrowing writer, so the decoded byte stream is a valid BCEL class while the filter sees CJK text | The `$$BCEL$$` prefix stays literal, so this only helps when the filter does not block that prefix. Reachability is usually through an EL, OGNL, or template gadget, so treat it as a chain sink |
| Jackson field names and escapes | The research reports a hex lookup indexed by the low 8 bits of the character, which lets non-ASCII characters supply hex digits in `\uXXXX` escapes (`\u丰丰耳失` reconstructing the digit `1`) | Confirm against the parser version before citing a CVE. The result is a hidden SQL or JSON token, so pair it with sql-injection for the downstream test |
| Fastjson `\u` and `\x` escapes | The research reports `Character.digit(c, 16)` accepting fullwidth, Thai, and Punjabi digits, and an illegal hex character defaulting to zero in the `\x` path, so `@type` can be smuggled without the literal string | This is a decoder variant, not the narrowing primitive. Test the parser's own tokenization first, then use insecure-deserialization for impact |
| Spring4Shell, CVE-2022-22965 | The research reports a multipart parameter name with ghost characters for `class` passing WAF rules while the binding layer narrows it back to `class` | Only useful when the underlying data-binding path is still vulnerable. A WAF bypass on a patched Spring is not a finding |
| Spring, CVE-2025-41242 | The vendor describes path traversal when static resources are served on a non-compliant servlet container; default Tomcat and Jetty configurations are stated to be not affected. The research reports a chain where narrowing produces `.%u002e` and a later `%u` decoder turns it into `..` | Verify that the container in front of you decodes `%uXXXX` before repeating the chain. Cite the vendor advisory, not a blog summary |
| JDK `com.sun.net.httpserver` response writers | The research reports response header writers narrowing reflected values, giving response splitting | No CVE link to rely on here. Test only when a response header reflects attacker input, and show two logical responses on the wire |
| Mail envelope and header builders | The research reports SMTP address and subject builders narrowing ghost CR and LF into real line breaks, producing attacker-chosen headers after a valid SPF/DKIM send | Test with a mailbox you control and show the raw message source. Do not send to third parties |
| Redis clients, Jodd `FileNameUtil`, XMLWriter, ActiveJ HTTP, Vert.x multipart | The research lists these as other writers that narrow on the way to RESP frames, file names, XML, or multipart parsing | Treat as untested leads. Confirm the sink and the component before writing a sentence about it |

Report hygiene: check every CVE number against the vendor advisory. Two corrections worth remembering, because both are easy to find in secondary notes: CVE-2025-57733 is a JetBrains TeamCity SMTP injection, and CVE-2026-21933 is an Oracle Java SE networking CVE whose public record does not describe response splitting. Neither advisory describes a char-to-byte narrowing primitive, so neither is evidence for a Java mail or JDK HttpServer claim.

## Testing Procedure

Run this against a target in scope, with an account and a baseline you can repeat. The whole procedure is ordinary HTTP tooling; no special scanner is needed.

1. Fingerprint the backend. Look for `Server: Apache-Coyote`, `JSESSIONID`, Spring whitelabel errors, Java stack traces, and framework cookies. A WAF can hide these; request a path the WAF does not cover only if it is in scope.

```bash
curl -sSI https://target/ | grep -Ei 'server|x-powered-by|set-cookie'
curl -sS https://target/does-not-exist | head -60
```

2. Pick one byte and one position where the literal byte changes behavior. Good targets: `.` for an extension filter or path resolution, `/` for a path separator, `%` for a later decode, `@` for a JSON field name or mail address, CR and LF for a header or mail line, `j`, `s`, `c`, `l`, `a`, `n` for class names and keywords, `"` and `'` for JSON or SQL quoting. Change one character only, so the response difference is attributable.

3. Send three controls at the same position: the literal byte, a neutral character that has no protocol meaning at that position, and the ghost character.

```bash
curl -sS -o /tmp/lit.body -D /tmp/lit.hdr 'https://target/download?name=report.txt'
curl -sS -o /tmp/neu.body -D /tmp/neu.hdr 'https://target/download?name=reportXtxt'
curl -sS -o /tmp/ghost.body -D /tmp/ghost.hdr 'https://target/download?name=report%E9%98%AEtxt'
sha256sum /tmp/lit.body /tmp/neu.body /tmp/ghost.body   # shasum -a 256 on macOS
```

Compare status, body hash, body length, `Location`, and `Content-Disposition`. The ghost response should match the literal response and differ from the neutral one. If it matches the neutral response, the character is being passed through or rejected, not narrowed.

4. Sweep `k` when the first candidate is inconclusive. Many candidates are rejected by the app charset, by a WAF non-ASCII rule, or by normalization; one block does not close the class. This stdlib-only script does one request per candidate, records a fingerprint, and prints candidates that behave like the literal byte.

```python
#!/usr/bin/env python3
import hashlib, urllib.error, urllib.parse, urllib.request

BASE = "https://target/download?name="
T = 0x2E                    # byte to smuggle
LITERAL = "report.txt"
NEUTRAL = "reportXtxt"
HEADERS = {"Cookie": "SESSION=<value>", "User-Agent": "ghostbits-probe"}

def probe(name):
    url = BASE + urllib.parse.quote(name, safe="")
    req = urllib.request.Request(url, headers=HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            body = r.read()
            return (r.status, len(body), hashlib.sha256(body).hexdigest(),
                    r.headers.get("Location"), r.headers.get("Content-Disposition"))
    except urllib.error.HTTPError as e:
        body = e.read()
        return (e.code, len(body), hashlib.sha256(body).hexdigest(), None, None)
    except Exception:
        return None

lit, neu = probe(LITERAL), probe(NEUTRAL)
print("literal", lit)
print("neutral", neu)
for k in range(1, 0x100):
    if 0xD8 <= k <= 0xDF:
        continue
    ch = chr((k << 8) | T)
    got = probe("report" + ch + "txt")
    if got and got == lit and got != neu:
        print("candidate k=0x%02X U+%04X" % (k, ord(ch)), got)
```

5. Try the transports that actually decode the character. Query strings first, then a JSON body, then a raw multipart body with `filename*`.

```bash
# JSON field. Raw UTF-8 and a \uXXXX escape are both valid transports.
cat > /tmp/ghost.json <<'JSON'
{"file":"notes阮txt"}
JSON
curl -sS -D - https://target/api/search \
  -H 'Content-Type: application/json' --data-binary @/tmp/ghost.json

# Same character as a JSON escape; the parser reconstructs U+962E.
printf '{"file":"notes\\u962Etxt"}\n' > /tmp/ghost-escape.json
curl -sS -D - https://target/api/search \
  -H 'Content-Type: application/json' --data-binary @/tmp/ghost-escape.json

# Multipart filename*. The UTF-8 bytes of 陪 are percent-encoded inside filename*,
# so the decoder reconstructs U+966A and the narrowing writer emits 0x6A ('j').
cat > /tmp/ghost.multipart <<'BODY'
--gb
Content-Disposition: form-data; name="file"; filename*=UTF-8''shell.%E9%99%AAsp
Content-Type: application/octet-stream

marker
--gb--
BODY
curl -sS -D - https://target/upload \
  -H 'Content-Type: multipart/form-data; boundary=gb' \
  --data-binary @/tmp/ghost.multipart
```

6. Prove the byte reached the sink. Depending on the target, this is the raw response header with a second header line, a stored file name and its content, a file read through traversal, a SQL boolean or timing difference, or the raw source of a mail you received. `curl --trace-ascii` records what you sent; `xxd` shows what came back. A 200 with the ghost character still in the response is not proof of narrowing.

7. Rotate the high byte and repeat the successful request with a different `k`. If both characters produce the same sink effect, the cause is the writer, not a quirk of one code point.

8. Identify the component and version, check the patch state, and only then decide whether the finding is the WAF bypass or the downstream impact.

## Reportable Evidence

A WAF bypass is not the finding. The finding is that a byte the filter did not see reached a sink that acted on it. Structure the report around the two views.

| Evidence level | What you have | Verdict |
|----------------|---------------|---------|
| 0 | Literal payload blocked, ghost payload returns 200 | Not a finding. No sink effect shown |
| 1 | Ghost response matches literal, differs from neutral, but no byte-level artifact | Interesting, not reportable yet |
| 2 | Byte-level artifact shows the narrowed ASCII at the sink (header line, stored filename, file content, SQL result, mail header) with controls | Reportable |
| 3 | The narrowed byte reaches an impact: file write or execution, traversal read, request smuggling, auth bypass, injection result | High severity |

The report needs:

- The exact request bytes, the target byte, the codepoint, and the high byte used. Percent-encoded UTF-8 is unambiguous.
- Three controls: literal, neutral, ghost, with status and body hash.
- Evidence that the filter allowed the ghost request (WAF request ID, provider log if authorized, or the absence of a block page in a reproducible request).
- The sink artifact, captured raw: response headers, file listing, mail source, query result. Text screenshots are not enough.
- The component and version, and the code pattern you believe narrows. If the target is black box, say the sink is inferred from behavior; do not assert the class.
- A second `k` that produces the same effect.
- Minimal data access and the smallest payload that proves the sink. Do not include a functional webshell, do not pivot, and redact third-party data.

## False Positives and False Negatives

False positives, in rough order of frequency:

- Filter bypass only. 403 becomes 200, but the value is echoed with the ghost character intact and no writer narrowed it. That is an encoding bypass, not this class.
- The application normalizes the character with NFKC and the resulting ASCII is what the filter missed. Fullwidth `．` becoming `.` is string normalization (see punycode-unicode), not a char-to-byte cast.
- The WAF decoded and blocked the payload, and the 200 you saw is an error page, a cached response, or a different route.
- A response difference caused by a neutral character that is meaningful at that position. Pick a neutral that the parser ignores, then verify with a second neutral.
- The app resolves or canonicalizes the path after narrowing and rejects the result. The byte reached the sink but had no effect.
- Your own client normalized the payload before sending. Confirm with `curl --trace-ascii` and `-g` / `--path-as-is` where the client would otherwise rewrite the URL.
- A lone surrogate in a JSON escape was replaced by the parser, not narrowed. The response may still differ because the parser rejected the body.

False negatives, in rough order of frequency:

- Only one `k` or one character class was tested. Some characters are rejected by a validator or a non-ASCII WAF rule while others pass; sweep and rotate.
- The transport was wrong. A raw UTF-8 header on a servlet container that decodes ISO-8859-1 never produces the chosen character. Use JSON, form data, query, or `filename*`.
- The chosen character has a compatibility decomposition and the stack normalizes. Try an NFKC-stable candidate.
- The endpoint filters the value to ASCII before the sink. Another endpoint or another field on the same component may not.
- The narrowing happens in a downstream component (outbound HTTP client, mail builder, Redis client) after application validation. Test outbound paths with a listener or a mailbox you control.
- The payload is truncated by a WAF body cap or a header limit because of the 2x to 3x expansion. Shorten the payload to only the bytes the filter matches.
- The target is patched. A WAF rule that blocks the literal CVE payload can still be bypassed, but that does not make a patched component vulnerable. Confirm the patch state before claiming impact.

## Adjacent Variants

The Ghost Bits / Cast Attack research also covers mechanisms that are not char-to-byte narrowing. They share the two-view idea but have different root causes, so route them to the correct skill.

| Variant | Mechanism | Where to take it |
|---------|-----------|------------------|
| Bit-arithmetic hex folding | A lax hex decoder maps an illegal character onto a legal digit with masks and shifts, reported as `%2>` folding to `%2E` (`.`) and `%6>` folding to `%6E` (`n`). The public Openfire CVE-2023-32315 and GeoServer CVE-2024-36401 payloads are hidden this way in the research | waf-bypass. This is decoder arithmetic, not a cast |
| Lax Unicode digit and hex acceptance | `Character.digit(c, 16)` accepts fullwidth, Thai, and Punjabi digits, and some lookup tables index by the low byte, so an escape or digit decoder accepts characters it should reject | punycode-unicode and waf-bypass |
| Charset mismatch and overlong UTF-8 | The bytes are mis-decoded, or an overlong encoding produces an ASCII byte | waf-bypass |
| Literal CRLF injection | Real CR and LF bytes are sent; no ghost character and no narrowing writer are involved | crlf-injection |

If the mechanism is a decoder folding a character, do not call it Ghost Bits in a report. The name is useful only when it points the fix at the narrowing writer.

## Chaining and Impact

- File upload with a narrowed `filename*`: the extension filter sees `陪` and the file system sees `j`. Chain to insecure-file-uploads for the execution check.
- Path traversal with narrowed `.` and `/`: the validator misses the dots and the resolver walks directories. Chain to path-traversal-lfi-rfi.
- Header or SMTP line breaks: narrowed CR and LF split a request, a response, or a mail message. Chain to http-request-smuggling, crlf-injection, and the mail impact in this skill.
- JSON field names and escapes: narrowed hex digits hide a SQL token or a deserialization key. Chain to sql-injection and insecure-deserialization.
- Class loader sinks such as BCEL: the whole payload is a narrowing stream in front of `defineClass`. Chain to expression-language-injection for reachability.
- WAF-only findings are informational at most. The reportable case is always the sink behind the filter.

## Kill Criteria

- The backend is not on the JVM. Stop.
- No filter or WAF blocks the literal payload. Use the literal payload; this class adds size and fragility for no gain.
- No narrowing writer is reachable from the filtered value. A code grep or a full differential sweep that shows pass-through is enough to stop; do not keep guessing characters.
- The container or framework has a correct encoder on every path you can reach. A bypass of a WAF rule in front of patched code is not a vulnerability.
- The sink validates or canonicalizes after narrowing, or the value never leaves the string layer.
- The only evidence is a status-code change. Keep it as an encoding observation, not a finding.

## Fix and Detection

- Replace every narrowing writer on text-to-wire paths with an explicit charset encoder: `getBytes(StandardCharsets.UTF_8)` for bytes, `OutputStreamWriter` or `CharsetEncoder` for streams. Treat the casts and `writeBytes` calls as bugs even when the current input is ASCII.
- Validate after decoding and normalizing, not before. For protocol fields, use a strict ASCII allowlist and reject anything outside it. Canonicalize paths after decoding and before file resolution.
- Do not trust a single view. A WAF or filter that must catch this class has to inspect the original string, the low-byte view, the URL-decoded view, and the NFKC view. Alert when one view carries a dangerous semantic the others do not.
- Detection signals: non-ASCII characters in file names, header values, mail addresses, or JSON keys where the grammar expects ASCII, and request bytes above `0x7E` adjacent to protocol delimiters. A request that a scanner calls a "weird 200" is worth a second look on a Java stack.

## References

- JLS 5.1.3, narrowing primitive conversion: https://docs.oracle.com/javase/specs/jls/se21/html/jls-5.html#jls-5.1.3
- JDK `DataOutputStream.writeBytes` and `OutputStream.write(int)` javadocs: https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/io/DataOutputStream.html and https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/io/OutputStream.html
- Apache HttpClient HTTPCLIENT-1974, CRLF injection and the `char[]` to `byte[]` cast: https://issues.apache.org/jira/browse/HTTPCLIENT-1974
- CVE-2023-32315 (Openfire), CVE-2024-36401 (GeoServer), CVE-2022-22965 (Spring4Shell), CVE-2025-41242 (Spring path traversal): use the vendor advisories for version and mechanism
- Cast Attack / Ghost Bits research, presented at Black Hat Asia 2026, as reported by the upstream note this skill adapts. Reproduce before citing.

Related skills: waf-bypass, punycode-unicode, crlf-injection, http-request-smuggling, insecure-file-uploads, path-traversal-lfi-rfi, sql-injection, insecure-deserialization, expression-language-injection.
