export type JsonDocument = { ok: true; value: unknown; raw: string } | { ok: false; raw: string };

export function parseJsonDocument(raw: string): JsonDocument {
  try {
    return { ok: true, value: JSON.parse(raw) as unknown, raw };
  } catch {
    return { ok: false, raw };
  }
}

export interface HttpHeader {
  name: string;
  value: string;
}

export interface HttpMessage {
  isHttp: boolean;
  kind: "request" | "response" | "unknown";
  method?: string;
  target?: string;
  version?: string;
  status?: number;
  statusText?: string;
  headers: HttpHeader[];
  body: string;
  bodyFormat: "json" | "markup" | "plain";
}

export function parseHttpMessage(raw: string): HttpMessage {
  const normalized = raw.replaceAll("\r\n", "\n").replaceAll("\r", "\n");
  const lines = normalized.split("\n");
  const start = (lines[0] ?? "").trim();
  const response = start.match(/^(HTTP\/\S+)\s+(\d{3})(?:\s+(.*))?$/i);
  const request = start.match(/^([A-Z]+)\s+(\S+)\s+(HTTP\/\S+)$/i);
  const headers: HttpHeader[] = [];
  let bodyStart = lines.length;

  for (let index = 1; index < lines.length; index += 1) {
    const line = lines[index];
    if (line.trim() === "") {
      bodyStart = index + 1;
      break;
    }
    const continuation = /^\s+(.*)$/.exec(line);
    if (continuation && headers.length > 0) {
      headers[headers.length - 1].value += ` ${continuation[1].trim()}`;
      continue;
    }
    const separator = line.indexOf(":");
    if (separator > 0) headers.push({ name: line.slice(0, separator).trim(), value: line.slice(separator + 1).trim() });
  }

  const body = bodyStart < lines.length ? lines.slice(bodyStart).join("\n") : "";
  const trimmed = body.trim();
  let bodyFormat: HttpMessage["bodyFormat"] = "plain";
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      JSON.parse(trimmed);
      bodyFormat = "json";
    } catch {
      bodyFormat = "plain";
    }
  } else if (trimmed.startsWith("<")) {
    bodyFormat = "markup";
  }

  if (!response && !request) {
    return { isHttp: false, kind: "unknown", headers, body, bodyFormat };
  }

  return {
    isHttp: true,
    kind: response ? "response" : "request",
    method: request?.[1],
    target: request?.[2],
    version: response?.[1] ?? request?.[3],
    status: response ? Number(response[2]) : undefined,
    statusText: response?.[3]?.trim() || undefined,
    headers,
    body,
    bodyFormat,
  };
}

/**
 * Checks whether a bracketed line prefix like `[control]` or `[card, cross-tenant]`
 * is an intentional narrative section header rather than Bash test syntax
 * (`[ "$code" = "200" ]`), a JSON/Python array (`["a"]`, `[1, 2]`), or a log tag
 * / numeric index (`[200]`, `[2026-12-02]`).
 */
export function isNarrativeLabel(label: string, trailing: string): boolean {
  const clean = label.trim();
  if (clean.length < 2 || clean.length > 48) return false;
  // Must start with a letter so `[200]`, `[0]`, `["a"]`, `[ "$x" ]`, `[+]` never match.
  if (!/^[A-Za-z]/.test(clean)) return false;
  // Reject shell / JSON / code punctuation inside the label.
  if (/["'${}=;|<>\\()[\]]/.test(clean)) return false;
  // Reject code operators immediately following `]` like `];` or `] &&` or `],`.
  const after = trailing.trimStart();
  if (/^(?:;|&&|\|\||,|\)|\])/.test(after)) return false;
  return true;
}

export interface ProbeBadge {
  text: string;
  tone: "ok" | "info" | "warn" | "error" | "neutral";
}

export type ProbeBlock =
  | { kind: "json"; value: unknown; raw: string }
  | { kind: "http"; raw: string }
  | { kind: "text"; text: string };

export interface ProbeSegment {
  title?: string;
  badges: ProbeBadge[];
  blocks: ProbeBlock[];
}

function httpStatusTone(code: number): ProbeBadge["tone"] {
  if (code >= 500) return "error";
  if (code >= 400) return "warn";
  if (code >= 300) return "info";
  if (code >= 200) return "ok";
  return "neutral";
}

/**
 * Extracts structured segments from multi-probe shell/tool output such as:
 *   === baseline valid DR
 *   {"handset_credential":"...","receipt":"BBCTF{...}"}
 *   HTTP 201
 * or:
 *   exit=0
 *   {"status":"accepted",...}
 *
 * Returns null if the output has no structured banners or JSON blocks so plain
 * terminal output stays a simple clean TextBlock.
 */
export function parseProbeSegments(raw: string): ProbeSegment[] | null {
  const normalized = raw.replaceAll("\r\n", "\n").replaceAll("\r", "\n").trim();
  if (!normalized) return null;

  const lines = normalized.split("\n");
  const segments: ProbeSegment[] = [];
  let current: { title?: string; badges: ProbeBadge[]; lines: string[] } = { badges: [], lines: [] };
  let sawBanner = false;
  let sawJson = false;

  const flushCurrent = () => {
    const blocks = splitLinesIntoProbeBlocks(current.lines);
    for (const b of blocks) {
      if (b.kind === "json") sawJson = true;
    }
    if (current.title || current.badges.length > 0 || blocks.length > 0) {
      segments.push({ title: current.title, badges: current.badges, blocks });
    }
    current = { badges: [], lines: [] };
  };

  for (const line of lines) {
    const trimmed = line.trim();

    // Banner line: `=== something ===` or `=== something` or `--- something ---`
    const banner = trimmed.match(/^(?:={3,}|-{3,})\s*([^=-].*?)\s*(?:={3,}|-{3,})?$/);
    if (banner && banner[1].trim().length >= 2 && banner[1].trim().length <= 120) {
      sawBanner = true;
      flushCurrent();
      current.title = banner[1].trim();
      continue;
    }

    // Standalone HTTP status line (`HTTP 201`, `HTTP/2 200`)
    const httpStat = trimmed.match(/^HTTP(?:\/[\d.]+)?\s+(\d{3})(?:\s+([A-Za-z ]{2,30}))?$/i);
    if (httpStat) {
      const code = Number(httpStat[1]);
      current.badges.push({ text: `HTTP ${code}`, tone: httpStatusTone(code) });
      continue;
    }

    // Standalone exit status line (`exit=0`, `settle=0`, `dispatch=0`, `round=0`, `open_exit=0`)
    const exitStat = trimmed.match(/^([a-zA-Z_][\w-]{0,20})=(0|[1-9]\d{0,2})$/);
    if (exitStat && (exitStat[1] === "exit" || exitStat[1].endsWith("_exit") || Number(exitStat[2]) === 0)) {
      const code = Number(exitStat[2]);
      current.badges.push({
        text: `${exitStat[1]}=${code}`,
        tone: code === 0 ? "ok" : "error",
      });
      continue;
    }

    current.lines.push(line);
  }
  flushCurrent();

  // Only treat as structured probe output if we actually found a banner or embedded JSON.
  if (!sawBanner && !sawJson) return null;
  if (segments.length === 0) return null;
  // Single segment with only 1 JSON block and no title/badges -> let pure JSON renderer handle it.
  if (
    segments.length === 1 &&
    !segments[0].title &&
    segments[0].badges.length === 0 &&
    segments[0].blocks.length === 1 &&
    segments[0].blocks[0].kind === "json"
  ) {
    return null;
  }

  return segments;
}

function splitLinesIntoProbeBlocks(lines: string[]): ProbeBlock[] {
  const blocks: ProbeBlock[] = [];
  let textBuf: string[] = [];

  const flushText = () => {
    const joined = textBuf.join("\n").trim();
    if (joined) {
      if (parseHttpMessage(joined).isHttp) {
        blocks.push({ kind: "http", raw: joined });
      } else {
        blocks.push({ kind: "text", text: joined });
      }
    }
    textBuf = [];
  };

  let i = 0;
  while (i < lines.length) {
    const trimmed = lines[i].trim();
    // Single-line JSON object or array
    if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
      const parsed = parseJsonDocument(trimmed);
      if (parsed.ok && typeof parsed.value === "object" && parsed.value !== null) {
        flushText();
        blocks.push({ kind: "json", value: parsed.value, raw: trimmed });
        i += 1;
        continue;
      }
    }

    // Multi-line JSON starting on this line
    if (trimmed === "{" || trimmed === "[") {
      const closeChar = trimmed === "{" ? "}" : "]";
      let endIdx = -1;
      for (let j = i + 1; j < Math.min(lines.length, i + 400); j += 1) {
        if (lines[j].trim() === closeChar) {
          const candidate = lines.slice(i, j + 1).join("\n");
          const parsed = parseJsonDocument(candidate);
          if (parsed.ok && typeof parsed.value === "object" && parsed.value !== null) {
            flushText();
            blocks.push({ kind: "json", value: parsed.value, raw: candidate });
            endIdx = j;
            break;
          }
        }
      }
      if (endIdx >= 0) {
        i = endIdx + 1;
        continue;
      }
    }

    textBuf.push(lines[i]);
    i += 1;
  }

  flushText();
  return blocks;
}

export type ContentKind = "queue" | "poc" | "narrative" | "transcript" | "http" | "json" | "probe" | "prose";

/**
 * Single classification point for every payload the console displays. New agent or
 * tool output formats extend this function (and ContentValue's one dispatch) instead
 * of each screen growing its own renderer and falling back to raw text.
 */
export function detectContentKind(raw: string): ContentKind {
  const text = raw.trim();
  if (!text) return "prose";

  if (/queue_token/i.test(text) && /connect_stream_data/i.test(text) && /Raw artifacts:/i.test(text)) return "queue";

  // JSON first: a JSON array also looks like a "\n[label]" line to the narrative rule.
  if ((text.startsWith("{") || text.startsWith("[")) && parseJsonDocument(text).ok) return "json";

  // Raw HTTP message before narrative so headers/bodies aren't misread.
  if (parseHttpMessage(text).isHttp) return "http";

  // Bracket-labelled evidence outranks the request/response detector, using strict
  // label validation so Bash `[ ... ]`, JSON arrays, and log timestamps do not hijack it.
  for (const match of text.matchAll(/(?:^|\n)\s*\[([^\]\n]+)\]([^\n]*)/g)) {
    if (isNarrativeLabel(match[1], match[2] ?? "")) {
      return "narrative";
    }
  }

  if (
    /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+/i.test(text) &&
    /((?:->|=>|→)\s*(?:HTTP\s+)?\d{3}|HTTP\s+\d{3}|Controls:)/i.test(text)
  ) {
    return "poc";
  }

  if (/^\s*\d+\)\s/m.test(text) || /(?:^|\n)\s*\$\s/m.test(text)) return "transcript";

  if (parseProbeSegments(text)) return "probe";

  return "prose";
}

export type HttpTokenTone = "method" | "url" | "key" | "status-2" | "status-3" | "status-4" | "status-5";

export interface HighlightToken {
  text: string;
  tone?: HttpTokenTone;
}

// Evidence prose mixes endpoints, statuses and inline JSON fragments. Paths need
// at least one inner slash so plain prose like "0 / limit" stays uncolored.
const TOKEN_PATTERN =
  /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b|\bHTTP(?:\/[\d.]+)?\s+(\d{3})\b|(?:(?:->|=>|→)\s*|\[\s*)(\d{3})\b\]?|\b((?:https?|wss):\/\/[^\s"'`<>()[\]{}]+)|(?<![\w/])(\/(?:[\w.-]+\/)+[\w.%-]*)|("(?:\\.|[^"\\]{1,80})")\s*:/g;

const MAX_HIGHLIGHT_LINE_LEN = 4000;

export function highlightHttpTokens(line: string): HighlightToken[] {
  if (line.length > MAX_HIGHLIGHT_LINE_LEN) {
    return [{ text: line }];
  }
  const tokens: HighlightToken[] = [];
  let cursor = 0;
  for (const match of line.matchAll(TOKEN_PATTERN)) {
    const index = match.index ?? 0;
    if (index > cursor) tokens.push({ text: line.slice(cursor, index) });
    if (match[1]) tokens.push({ text: match[1], tone: "method" });
    else if (match[2] ?? match[3]) {
      const status = Number(match[2] ?? match[3]);
      const tone: HttpTokenTone =
        status >= 500 ? "status-5" : status >= 400 ? "status-4" : status >= 300 ? "status-3" : "status-2";
      tokens.push({ text: match[0], tone });
    } else if (match[4]) tokens.push({ text: match[4], tone: "url" });
    else if (match[5]) tokens.push({ text: match[5], tone: "url" });
    else if (match[6]) tokens.push({ text: match[6], tone: "key" });
    cursor = index + match[0].length;
  }
  if (cursor < line.length) tokens.push({ text: line.slice(cursor) });
  return tokens;
}

export function payloadSummary(raw: string, fields: string[]): string {
  const parsed = parseJsonDocument(raw);
  if (parsed.ok && parsed.value && typeof parsed.value === "object" && !Array.isArray(parsed.value)) {
    const value = parsed.value as Record<string, unknown>;
    for (const field of fields) {
      const text = value[field];
      if (typeof text === "string" && text.trim()) return text;
    }
  }
  return raw;
}

function previewValue(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean" || value == null) return String(value);
  return JSON.stringify(value);
}

/**
 * Stable React key for a ContentValue section (FE-14). Derived from the
 * section's label + text (FNV-1a), so identity follows content across
 * re-renders/reorders instead of shifting with array index. Identical
 * duplicate sections share a base key; the renderer appends an occurrence
 * suffix for those (see content-value.tsx). Pure and position-independent.
 */
export function sectionKey(section: { label: string; text: string }): string {
  const input = `${section.label}\n${section.text}`;
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return `${section.label}:${(hash >>> 0).toString(16).padStart(8, "0")}`;
}

export function toolInputPreview(input: unknown): string {
  if (typeof input === "string") return input;
  if (!input || typeof input !== "object" || Array.isArray(input)) return "No arguments";
  const record = input as Record<string, unknown>;
  if (typeof record.command === "string" && record.command.trim()) return record.command;
  const entries = Object.entries(record);
  if (entries.length === 0) return "No arguments";
  return entries
    .slice(0, 2)
    .map(([key, value]) => `${key}: ${previewValue(value)}`)
    .join(" · ");
}
