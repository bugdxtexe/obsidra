function isNarrativeLabel(label: string, trailing: string): boolean {
  const clean = label.trim();
  if (clean.length < 2 || clean.length > 48) return false;
  if (!/^[A-Za-z]/.test(clean)) return false;
  if (/["'${}=;|<>\\()[\]]/.test(clean)) return false;
  const after = trailing.trimStart();
  if (/^(?:;|&&|\|\||,|\)|\])/.test(after)) return false;
  return true;
}

export interface EvidenceEndpoint {
  method: string;
  url: string;
}

export interface EvidenceStep {
  id: string;
  actor: "Victim" | "Attacker" | "System" | "Victim + attacker" | "Impact";
  title: string;
  summary: string;
  request?: string;
  response?: string;
  time?: string;
  machineUid?: string;
  connectionLink?: string;
  raw: string[];
}

export interface EvidenceTranscriptBlock {
  title?: string;
  method?: string;
  command?: string;
  status?: number;
  response?: string;
  responseJson?: unknown;
  note?: string;
}

export interface EvidenceJsonModel {
  reporter?: string;
  poc?: string;
  severity?: string;
  vulnclass?: string;
  summary?: string;
  fields: { label: string; value: string }[];
}

export interface PocRequest {
  method: string;
  target: string;
  body?: unknown;
}

export interface PocResponse {
  status: number;
  size?: string;
  body?: unknown;
}

export interface PocFlow {
  request?: PocRequest;
  response?: PocResponse;
  controls: { body: unknown; outcome: string }[];
  observations: string[];
  notes: string[];
  artifacts: string[];
}

export interface NarrativeEvidenceModel {
  blocks: { label?: string; text: string }[];
}

export interface EvidenceModel {
  kind: "queue" | "json" | "transcript" | "generic";
  title: string;
  raw: string;
  endpoints: EvidenceEndpoint[];
  steps: EvidenceStep[];
  queueIds: string[];
  queueTokens: number[];
  waitingFrames: number;
  capacity?: { total: number; used: number; assignable: number };
  retryQueueId?: string;
  lateSubscriptionCount: number;
  anonymousStatus?: number;
  artifacts: string[];
  artifactRoot?: string;
  validationNote?: string;
  impactText?: string;
  json?: EvidenceJsonModel;
  flow?: PocFlow;
  narrative?: NarrativeEvidenceModel;
  transcript?: { blocks: EvidenceTranscriptBlock[] };
}

function extractEndpoints(raw: string): EvidenceEndpoint[] {
  const endpoints: EvidenceEndpoint[] = [];
  const seen = new Set<string>();
  const add = (method: string, url: string) => {
    const key = `${method} ${url}`;
    if (!seen.has(key)) {
      seen.add(key);
      endpoints.push({ method, url });
    }
  };

  const pathRequest = raw.match(/\b(POST|GET|PUT|PATCH|DELETE)\s+(\/(?:api|app-stream-sessions)\/[^\s{]+)/i);
  if (pathRequest) add(pathRequest[1].toUpperCase(), pathRequest[2]);

  const socket = raw.match(/wss:\/\/[^\s]+/i);
  if (socket) add("WSS", socket[0].replace(/["',]+$/, ""));

  const impact = raw.match(/Impact:\s*(GET|POST)\s+(https?:\/\/[^\s]+)/i);
  if (impact) add(impact[1].toUpperCase(), impact[2]);

  return endpoints;
}

function parseQueueEvidence(raw: string): EvidenceModel {
  const lines = raw.split("\n");
  const queueRange = raw.match(/all six victim entries\s+(\d+)\.\.(\d+)/i);
  const queueIds: string[] = [];
  if (queueRange) {
    const first = Number(queueRange[1]);
    const last = Number(queueRange[2]);
    for (let id = first; id <= last; id += 1) queueIds.push(String(id));
  }

  const tokenMatch = raw.match(/token\s+(\d+(?:->\d+)+)/i);
  const queueTokens = tokenMatch ? tokenMatch[1].split("->").map(Number) : [];
  const waitingFrames = Number(raw.match(/\((\d+)x,\s*token/i)?.[1] ?? 0);
  const capacityMatch = raw.match(
    /total_capacity\s+(\d+),\s*used_capacity\s+(\d+),\s*assignable_machine_count\s+(\d+)/i,
  );
  const capacity = capacityMatch
    ? { total: Number(capacityMatch[1]), used: Number(capacityMatch[2]), assignable: Number(capacityMatch[3]) }
    : undefined;
  const retryQueueId = raw.match(/"wait_listed_user_id"\s*:\s*(\d+)/)?.[1];
  const lateIds = raw.match(/late re-subscription to already-fulfilled ids\s+([\d/]+)/i)?.[1];
  const lateSubscriptionCount = lateIds ? lateIds.split("/").filter(Boolean).length : 0;
  const anonymousStatus = Number(raw.match(/Impact:[\s\S]*?->\s*(\d{3})/i)?.[1] ?? 0) || undefined;
  const artifactMatch = raw.match(/Raw artifacts:\s*(\S+)\/\{([^}]+)\}/i);
  const artifactRoot = artifactMatch?.[1];
  const artifacts = artifactMatch
    ? artifactMatch[2]
        .split(",")
        .map((name) => name.trim())
        .filter(Boolean)
    : [];
  const primaryMachine = raw.match(/"uid"\s*:\s*"([0-9a-f-]{20,})"/i)?.[1];
  const connectionLink = raw.match(/"connection_link"\s*:\s*"([^"]+)"/i)?.[1];
  const socket = raw.match(/wss:\/\/[^\s]+/i)?.[0].replace(/["',]+$/, "");
  const impactEndpoint = raw.match(/Impact:\s*GET\s+(https?:\/\/[^\s]+)/i)?.[1];

  // Step details come only from the raw text above: a field that is not
  // present stays undefined (the viewer omits it) instead of falling back
  // to a previous incident's value.
  const queuedAt =
    raw.match(/\((\d{2}:\d{2}:\d{2}Z)[^)]*total_capacity/i)?.[1] ?? raw.match(/(\d{2}:\d{2}:\d{2}Z)/)?.[1];
  const queuedStatus = raw.match(/HTTP\s+(\d{3})/i)?.[1];
  const queuedUserId = raw.match(/"user_id"\s*:\s*(\d+)/)?.[1];
  const queuedParts = [
    queuedStatus ? `HTTP ${queuedStatus}` : undefined,
    /"action"\s*:\s*"wait_listed"/i.test(raw) ? "wait_listed" : undefined,
    queuedUserId ? `user ${queuedUserId}` : undefined,
  ].filter((part): part is string => part !== undefined);
  const promotionTimes = [...raw.matchAll(/(\d{2}:\d{2}:\d{2}Z)[^\n]*connect_stream_data/gi)].map((m) => m[1]);
  const machineStatus = raw.match(/"status"\s*:\s*"([^"]+)"/i)?.[1];
  const friendlyStatus = raw.match(/"friendly_status"\s*:\s*"([^"]+)"/i)?.[1];
  const streamId = raw.match(/"stream_id"\s*:\s*(\d+)/i)?.[1];
  const clientCode = raw.match(/"client_code"\s*:\s*(\d+)/i)?.[1];
  const promotionParts = [
    machineStatus && friendlyStatus ? `${machineStatus} / ${friendlyStatus}` : (machineStatus ?? friendlyStatus),
    streamId ? `stream ${streamId}` : undefined,
    clientCode ? `client ${clientCode}` : undefined,
  ].filter((part): part is string => part !== undefined);
  let impactResponse: string | undefined;
  if (anonymousStatus) impactResponse = `HTTP ${anonymousStatus} · TURN credentials exposed`;
  else if (impactEndpoint) impactResponse = "TURN credentials exposed";

  const steps: EvidenceStep[] = [
    {
      id: "victim-queue",
      actor: "Victim",
      title: "Victim is placed in the queue",
      summary: "The stream is at capacity. The victim receives a sequential waitlist ID.",
      request: raw.match(/\bPOST\s+\/[^\s{]+/i)?.[0],
      response: queuedParts.length > 0 ? queuedParts.join(" · ") : undefined,
      time: queuedAt,
      raw: lines.slice(0, 1),
    },
    {
      id: "attacker-subscribe",
      actor: "Attacker",
      title: "Cookie-less attacker subscribes to the victim’s queue ID",
      summary: "Only the guessed integer and an Origin header are required. No account or connect request is used.",
      request: socket ? `WSS ${socket}` : undefined,
      response: "Subscription accepted · waiting frames received",
      raw: lines.slice(1, 3),
    },
    {
      id: "machine-promotion",
      actor: "System",
      title: "The victim’s machine assignment is sent to the attacker",
      summary: "Queue promotion discloses the connection link, machine UID, stream metadata, and ready state.",
      response: promotionParts.length > 0 ? promotionParts.join(" · ") : undefined,
      time: promotionTimes[0],
      machineUid: primaryMachine,
      connectionLink,
      raw: lines.slice(3, 4),
    },
    {
      id: "victim-retry",
      actor: "Victim + attacker",
      title: "A victim retry exposes a second, different machine",
      summary: "The attacker pre-subscribed to the next guessed ID before the victim process retried.",
      request: retryQueueId ? `connect · wait_listed_user_id ${retryQueueId}` : undefined,
      response: "Second machine assigned · running / ready",
      time: promotionTimes[1],
      raw: lines.slice(4, 7),
    },
    {
      id: "credential-impact",
      actor: "Impact",
      title: "The machine UID yields live TURN credentials anonymously",
      summary: "The guessed queue ID leads to a live victim-assigned machine and its media-plane credentials.",
      request: impactEndpoint ? `GET ${impactEndpoint}` : undefined,
      response: impactResponse,
      raw: lines.slice(8, 9),
    },
  ];

  return {
    kind: "queue",
    title: "Unauthenticated queue hijack",
    raw,
    endpoints: extractEndpoints(raw),
    steps,
    queueIds,
    queueTokens,
    waitingFrames,
    capacity,
    retryQueueId,
    lateSubscriptionCount,
    anonymousStatus,
    artifacts,
    artifactRoot,
    validationNote: lines.find((line) => line.startsWith("Same leak")),
    impactText: lines.find((line) => line.startsWith("Impact:")),
  };
}

function readJsonObject(input: string, start: number): { value: unknown; end: number } | null {
  if (input[start] !== "{") return null;
  let depth = 0;
  let quoted = false;
  let escaped = false;
  for (let index = start; index < input.length; index += 1) {
    const char = input[index];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (char === "\\" && quoted) {
      escaped = true;
      continue;
    }
    if (char === '"') quoted = !quoted;
    if (quoted) continue;
    if (char === "{") depth += 1;
    if (char === "}") depth -= 1;
    if (depth === 0) {
      try {
        return { value: JSON.parse(input.slice(start, index + 1)) as unknown, end: index + 1 };
      } catch {
        return null;
      }
    }
  }
  return null;
}

export function parsePocFlow(raw: string): PocFlow {
  const flow: PocFlow = { controls: [], observations: [], notes: [], artifacts: [] };
  const request = raw.match(/\b(GET|POST|PUT|PATCH|DELETE)\s+(\/\S+|https?:\/\/\S+)/i);
  if (request) {
    const body = readJsonObject(raw, (request.index ?? 0) + request[0].length + 1);
    flow.request = {
      method: request[1].toUpperCase(),
      target: request[2],
      body: body?.value,
    };
  }

  const response = raw.match(/(?:->|=>|→)\s*(?:HTTP(?:\/[\d.]+)?\s+)?(\d{3})(?:\s*\(([^)]+)\))?/i);
  if (response) {
    const bodyStart = raw.indexOf("{", (response.index ?? 0) + response[0].length);
    flow.response = {
      status: Number(response[1]),
      size: response[2],
      body: bodyStart >= 0 ? readJsonObject(raw, bodyStart)?.value : undefined,
    };
  }

  const controlsStart = raw.search(/Controls:\s*/i);
  if (controlsStart >= 0) {
    const controlsEnd = raw.indexOf("checkAccountInfo", controlsStart);
    const region = raw.slice(controlsStart, controlsEnd >= 0 ? controlsEnd : undefined);
    const pattern = /\{/g;
    let match = pattern.exec(region);
    while (match) {
      const body = readJsonObject(region, match.index);
      if (!body) break;
      const rest = region.slice(body.end);
      const outcome =
        rest
          .match(/(?:->|→)\s*([^;]+)/)?.[1]
          ?.trim()
          .replace(/\.$/, "") || "Observed";
      flow.controls.push({ body: body.value, outcome });
      pattern.lastIndex = body.end;
      match = pattern.exec(region);
    }
  }

  const repeated = raw.match(/repeated[^;]*?(?=\s+Controls:|$)/i);
  if (repeated) flow.observations.push(repeated[0].trim());
  const wrongPassword = raw.match(/checkAccountInfo\([^;]*?both times\./i);
  if (wrongPassword) flow.observations.push(wrongPassword[0].trim());
  const throughput = raw.match(/\d[\d,]*\s+concurrent[\s\S]*?(?=\s+Client\s+\/|\s+Raw:|$)/i);
  if (throughput) flow.observations.push(throughput[0].trim());

  const intro = raw.match(/^[^;]*?(?=\b(?:GET|POST|PUT|PATCH|DELETE)\s)/i);
  if (intro?.[0].trim()) flow.notes.push(intro[0].trim());
  const client = raw.match(/Client\s+\/[\s\S]*?(?=\s+Raw:|$)/i);
  if (client) flow.notes.push(client[0].trim());
  const artifacts = raw.match(/Raw:\s*([^;]+)\.?\s*$/i);
  if (artifacts)
    flow.artifacts = artifacts[1]
      .split(",")
      .map((item) => item.trim().replace(/\.$/, ""))
      .filter(Boolean);
  return flow;
}

function parseJsonEvidence(raw: string): EvidenceModel | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) return null;
  let obj: Record<string, unknown>;
  try {
    obj = JSON.parse(trimmed) as Record<string, unknown>;
  } catch {
    return null;
  }
  if (!obj || typeof obj !== "object") return null;

  const evidence = obj.evidence;
  let poc = typeof obj.poc === "string" ? obj.poc : "";
  let severity = typeof obj.severity === "string" ? obj.severity : undefined;
  let vulnclass = typeof obj.vulnclass === "string" ? obj.vulnclass : undefined;

  if (evidence && typeof evidence === "object") {
    const nested = evidence as Record<string, unknown>;
    if (!poc && typeof nested.poc === "string") poc = nested.poc;
    if (!severity && typeof nested.severity === "string") severity = nested.severity;
    if (!vulnclass && typeof nested.vulnclass === "string") vulnclass = nested.vulnclass;
  }

  if (!poc && typeof evidence === "string") poc = evidence;
  if (!poc && !vulnclass) return null;

  const fields: { label: string; value: string }[] = [];
  for (const [key, value] of Object.entries(obj)) {
    if (["poc", "evidence", "severity", "vulnclass", "by"].includes(key)) continue;
    if (typeof value === "string" || typeof value === "number") {
      fields.push({ label: key.replace(/_/g, " "), value: String(value) });
    }
  }

  return {
    kind: "json",
    title: "Finding evidence",
    raw,
    endpoints: extractEndpoints(poc || raw),
    steps: [],
    queueIds: [],
    queueTokens: [],
    waitingFrames: 0,
    lateSubscriptionCount: 0,
    artifacts: [],
    json: {
      reporter: typeof obj.by === "string" ? obj.by : typeof obj.reporter === "string" ? obj.reporter : undefined,
      poc,
      severity,
      vulnclass,
      summary: typeof obj.summary === "string" ? obj.summary : undefined,
      fields,
    },
    flow: poc ? parsePocFlow(poc) : undefined,
  };
}

function extractResponseParts(text: string): { status?: number; json?: unknown; text: string } {
  const statusMatch = text.match(/^(?:HTTP(?:\/[\d.]+)?\s+)?(\d{3})\b/i);
  const status = statusMatch ? Number(statusMatch[1]) : undefined;
  const brace = text.indexOf("{");
  const jsonObj = brace >= 0 ? readJsonObject(text, brace) : null;
  return { status, json: jsonObj?.value, text };
}

function parseInlineRequestArrow(text: string): { method: string; command: string; response: string } | null {
  const arrow = text.match(/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(.+?)\s*(?:->|=>|→)\s*(.+)$/i);
  if (!arrow) return null;
  return {
    method: arrow[1].toUpperCase(),
    command: `${arrow[1].toUpperCase()} ${arrow[2].trim()}`,
    response: arrow[3].trim(),
  };
}

function parseTranscriptEvidence(raw: string): EvidenceModel | null {
  const lines = raw.split("\n");
  const blocks: EvidenceTranscriptBlock[] = [];
  let current: EvidenceTranscriptBlock | null = null;
  let sawSignal = false;
  const flush = () => {
    if (current) {
      if (current.response && (current.status === undefined || current.responseJson === undefined)) {
        const parts = extractResponseParts(current.response);
        if (current.status === undefined) current.status = parts.status;
        if (current.responseJson === undefined) current.responseJson = parts.json;
      }
      blocks.push(current);
    }
    current = null;
  };

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    const numbered = trimmed.match(/^(\d+)\)\s*(.+)$/);
    if (numbered) {
      flush();
      const rest = numbered[2].trim();
      const inline = parseInlineRequestArrow(rest);
      if (inline) {
        sawSignal = true;
        const parts = extractResponseParts(inline.response);
        blocks.push({
          title: `Step ${numbered[1]}`,
          method: inline.method,
          command: inline.command,
          status: parts.status,
          response: inline.response,
          responseJson: parts.json,
        });
      } else {
        current = { title: rest };
      }
      continue;
    }

    if (trimmed.startsWith("$ ")) {
      sawSignal = true;
      if (current?.command) flush();
      current ??= {};
      current.command = trimmed.slice(2);
      continue;
    }

    const inline = parseInlineRequestArrow(trimmed);
    if (inline) {
      sawSignal = true;
      flush();
      const parts = extractResponseParts(inline.response);
      blocks.push({
        method: inline.method,
        command: inline.command,
        status: parts.status,
        response: inline.response,
        responseJson: parts.json,
      });
      continue;
    }

    if (/^HTTP\/?[\d.]*\s+\d{3}\b/i.test(trimmed) || /^HTTP\s+\d{3}\b/i.test(trimmed)) {
      sawSignal = true;
      current ??= {};
      current.response = current.response ? `${current.response}\n${trimmed}` : trimmed;
      continue;
    }

    current ??= {};
    current.response = current.response ? `${current.response}\n${trimmed}` : trimmed;
  }
  flush();

  if (!sawSignal) return null;
  if (blocks.length === 0) return null;

  return {
    kind: "transcript",
    title: "Request / response transcript",
    raw,
    endpoints: extractEndpoints(raw),
    steps: [],
    queueIds: [],
    queueTokens: [],
    waitingFrames: 0,
    lateSubscriptionCount: 0,
    artifacts: [],
    transcript: { blocks },
  };
}

export function parseNarrativeEvidence(raw: string): NarrativeEvidenceModel | null {
  const markers = [...raw.matchAll(/(?:^|\n)\s*\[([^\]\n]+)\]([^\n]*)/g)].filter((m) =>
    isNarrativeLabel(m[1], m[2] ?? ""),
  );
  if (markers.length === 0) return null;
  const blocks: { label?: string; text: string }[] = [];
  const prefix = raw.slice(0, markers[0].index).trim();
  if (prefix) blocks.push({ label: "Context", text: prefix });
  markers.forEach((marker, index) => {
    // Advance past the `[label]` token itself (preserving any trailing text on the same line).
    const full = marker[0];
    const closeIdx = full.indexOf("]");
    const start = (marker.index ?? 0) + closeIdx + 1;
    const end = markers[index + 1]?.index ?? raw.length;
    const text = raw.slice(start, end).trim();
    if (text) blocks.push({ label: marker[1].trim(), text });
  });
  return blocks.length > 0 ? { blocks } : null;
}

export function parseEvidence(raw: string): EvidenceModel {
  if (/queue_token/i.test(raw) && /connect_stream_data/i.test(raw) && /Raw artifacts:/i.test(raw)) {
    return parseQueueEvidence(raw);
  }

  // The finding-detail endpoint unwraps the graph's {"by","poc"} envelope.
  // Parse this plain-text PoC with the same structured request/response flow.
  if (!raw.trim().startsWith("{")) {
    const flow = parsePocFlow(raw);
    if ((flow.request || flow.response) && (flow.controls.length > 0 || flow.observations.length > 0)) {
      return {
        kind: "json",
        title: "Structured proof",
        raw,
        endpoints: extractEndpoints(raw),
        steps: [],
        queueIds: [],
        queueTokens: [],
        waitingFrames: 0,
        lateSubscriptionCount: 0,
        artifacts: [],
        json: { poc: raw, fields: [] },
        flow,
      };
    }
  }

  const json = parseJsonEvidence(raw);
  const narrative = parseNarrativeEvidence(json?.json?.poc ?? raw);
  if (narrative) {
    if (json) {
      json.narrative = narrative;
      return json;
    }
    return {
      kind: "generic",
      title: "Structured observations",
      raw,
      endpoints: extractEndpoints(raw),
      steps: [],
      queueIds: [],
      queueTokens: [],
      waitingFrames: 0,
      lateSubscriptionCount: 0,
      artifacts: [],
      narrative,
    };
  }

  if (json) return json;

  const transcript = parseTranscriptEvidence(raw);
  if (transcript) return transcript;

  return {
    kind: "generic",
    title: "Evidence",
    raw,
    endpoints: extractEndpoints(raw),
    steps: [],
    queueIds: [],
    queueTokens: [],
    waitingFrames: 0,
    lateSubscriptionCount: 0,
    artifacts: [],
  };
}
