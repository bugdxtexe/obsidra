import {
  detectContentKind,
  highlightHttpTokens,
  isNarrativeLabel,
  parseHttpMessage,
  parseJsonDocument,
  parseProbeSegments,
  payloadSummary,
  sectionKey,
  toolInputPreview,
} from "./content-model.ts";
import assert from "node:assert/strict";
import { describe, it } from "node:test";

describe("parseJsonDocument", () => {
  it("parses nested JSON without changing values", () => {
    const result = parseJsonDocument('{"tool":"Bash","arguments":{"command":"ls","timeout":30}}');
    assert.equal(result.ok, true);
    if (result.ok) {
      assert.equal(result.value.tool, "Bash");
      assert.equal(result.value.arguments.timeout, 30);
    }
  });

  it("returns the exact original text for non-JSON content", () => {
    const result = parseJsonDocument("curl https://example.com\nHTTP 200");
    assert.equal(result.ok, false);
    assert.equal(result.raw, "curl https://example.com\nHTTP 200");
  });
});

describe("parseHttpMessage", () => {
  it("structures a request line, headers and JSON body", () => {
    const result = parseHttpMessage(
      'POST /api/v1/login?next=%2Fadmin HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{"username":"operator","remember":true}',
    );
    assert.equal(result.isHttp, true);
    assert.equal(result.kind, "request");
    assert.equal(result.method, "POST");
    assert.equal(result.target, "/api/v1/login?next=%2Fadmin");
    assert.equal(result.headers.length, 2);
    assert.equal(result.headers[0].name, "Host");
    assert.equal(result.bodyFormat, "json");
  });

  it("structures a response and preserves its body", () => {
    const result = parseHttpMessage(
      "HTTP/1.1 503 Service Unavailable\nRetry-After: 30\nContent-Type: text/plain\n\ncapacity full",
    );
    assert.equal(result.isHttp, true);
    assert.equal(result.kind, "response");
    assert.equal(result.status, 503);
    assert.equal(result.body, "capacity full");
    assert.equal(result.headers[0].value, "30");
  });

  it("handles a header-only message and non-HTTP text", () => {
    assert.equal(parseHttpMessage("GET /health HTTP/1.1\nHost: example.com").body, "");
    assert.equal(parseHttpMessage("not an HTTP message").isHttp, false);
  });
});

describe("toolInputPreview", () => {
  it("uses the command instead of a JSON envelope", () => {
    assert.equal(toolInputPreview({ command: "curl https://example.com", timeout: 30 }), "curl https://example.com");
  });

  it("summarizes named arguments for other tools", () => {
    assert.equal(
      toolInputPreview({ url: "https://example.com", method: "GET" }),
      "url: https://example.com · method: GET",
    );
    assert.equal(toolInputPreview({}), "No arguments");
  });
});

describe("payloadSummary", () => {
  it("returns human text from a node payload without escaped newlines or a JSON envelope", () => {
    const value = payloadSummary(
      '{"summary":"Account accepts any companyId.\\nLEAD: POST /portalApi/login/v1/checkAccountInfo"}',
      ["summary"],
    );
    assert.equal(value, "Account accepts any companyId.\nLEAD: POST /portalApi/login/v1/checkAccountInfo");
  });

  it("uses goal text and intent summaries without inventing fields", () => {
    assert.equal(payloadSummary('{"text":"Gain admin access"}', ["text"]), "Gain admin access");
    assert.equal(payloadSummary('{"other":"untouched"}', ["summary"]), '{"other":"untouched"}');
    assert.equal(payloadSummary("plain text", ["summary"]), "plain text");
  });
});

describe("highlightHttpTokens", () => {
  it("colors methods, URLs and HTTP status codes by class", () => {
    const tokens = highlightHttpTokens("POST /api/login -> HTTP 200 then GET https://vulnbank.org/.env -> HTTP 500");
    assert.deepEqual(
      tokens.map((t) => [t.text, t.tone ?? null]).filter(([, tone]) => tone),
      [
        ["POST", "method"],
        ["/api/login", "url"],
        ["HTTP 200", "status-2"],
        ["GET", "method"],
        ["https://vulnbank.org/.env", "url"],
        ["HTTP 500", "status-5"],
      ],
    );
  });

  it("colors arrow status results and wss endpoints", () => {
    const tokens = highlightHttpTokens("connect -> 400 notFound; wss://cable?id=68660");
    assert.deepEqual(
      tokens.map((t) => [t.text, t.tone ?? null]).filter(([text]) => text.trim()),
      [
        ["connect ", null],
        ["-> 400", "status-4"],
        [" notFound; ", null],
        ["wss://cable?id=68660", "url"],
      ],
    );
  });

  it("colors bracketed status notation used in tool output", () => {
    const tokens = highlightHttpTokens("same num again 1 [200] len=7 |success then [404] miss [2000] count");
    const toned = tokens.map((t) => [t.text, t.tone ?? null]).filter(([, tone]) => tone);
    assert.deepEqual(toned, [
      ["[200]", "status-2"],
      ["[404]", "status-4"],
    ]);
  });

  it("colors endpoint paths and inline JSON keys inside prose evidence", () => {
    const tokens = highlightHttpTokens('POST /api/virtual-cards/1677/update-limit {"current_balance":"NaN"} -> 200');
    const toned = tokens.map((t) => [t.text, t.tone ?? null]).filter(([, tone]) => tone);
    assert.deepEqual(toned, [
      ["POST", "method"],
      ["/api/virtual-cards/1677/update-limit", "url"],
      ['"current_balance"', "key"],
      ["-> 200", "status-2"],
    ]);
  });

  it("does not color ordinary slashes or quoted prose", () => {
    const tokens = highlightHttpTokens('balance 0 / limit 1000, and/or 10/15, the word "NaN" here');
    assert.ok(tokens.every((token) => token.tone === undefined));
  });

  it("leaves plain numbers and prose untouched", () => {
    const tokens = highlightHttpTokens("balance 1000 with 15 workers and no request here");
    assert.ok(tokens.every((token) => token.tone === undefined));
  });
});

describe("detectContentKind", () => {
  it("classifies every content variant the console renders", () => {
    const cases = [
      ["queue", '{"by":"w","poc":"x"} queue_token 7 connect_stream_data Raw artifacts: /a/b/{c.log}'],
      ["http", "HTTP/1.1 503 Service Unavailable\nRetry-After: 30\n\ncapacity full"],
      ["http", "GET /api/health HTTP/1.1\nHost: example.com\n\n"],
      ["json", '{"user_id":68660,"action":"wait_listed"}'],
      ["json", '[{"id":1},{"id":2}]'],
      ["narrative", "Context line.\n[card, cross-tenant] POST /x -> 200\n[control] -> 400"],
      ["transcript", "1) Step one:\n$ curl -sk https://x/\nHTTP 500, body"],
      ["poc", 'POST /api/login {"a":1} -> HTTP 200 {"ok":true}; Controls: {"a":2} -> notFound'],
      ["prose", "Plain sentence with no structure at all."],
    ];
    for (const [expected, text] of cases) {
      assert.equal(detectContentKind(text), expected, text.slice(0, 40));
    }
  });

  it("treats empty and whitespace content as prose", () => {
    assert.equal(detectContentKind(""), "prose");
    assert.equal(detectContentKind("   \n  "), "prose");
  });

  it("does not misclassify bash test brackets, python lists, or log timestamps as narrative", () => {
    assert.equal(isNarrativeLabel('"$code" = "200"', " && echo ok"), false);
    assert.equal(isNarrativeLabel("200", " ok"), false);
    assert.equal(isNarrativeLabel("2026-12-02", " started"), false);
    assert.equal(isNarrativeLabel("'a', 'b'", ""), false);
    assert.equal(detectContentKind('if\n[ "$code" = "200" ]; then echo ok; fi'), "prose");
  });

  it("classifies multi-probe tool output with === headers and JSON bodies as probe", () => {
    const raw = `=== baseline valid DR
{"handset_credential":"24a7","receipt":"BBCTF{abc}"}

HTTP 201
=== round override -> Farrowdeen
{"error":"invalid_round"}

HTTP 422`;
    assert.equal(detectContentKind(raw), "probe");
    const segs = parseProbeSegments(raw);
    assert.ok(segs);
    assert.equal(segs.length, 2);
    assert.equal(segs[0].title, "baseline valid DR");
    assert.deepEqual(segs[0].badges, [{ text: "HTTP 201", tone: "ok" }]);
    assert.equal(segs[0].blocks[0].kind, "json");
    assert.equal(segs[1].title, "round override -> Farrowdeen");
    assert.deepEqual(segs[1].badges, [{ text: "HTTP 422", tone: "warn" }]);
  });

  it("parses exit=0 + JSON response output as probe", () => {
    const raw = `exit=0\n{"desk":"/v1/regions/Clatterwold/dispatch","status":"accepted"}`;
    const segs = parseProbeSegments(raw);
    assert.ok(segs);
    assert.equal(segs.length, 1);
    assert.deepEqual(segs[0].badges, [{ text: "exit=0", tone: "ok" }]);
    assert.equal(segs[0].blocks[0].kind, "json");
  });
});

describe("sectionKey", () => {
  it("is stable for the same label+text regardless of position", () => {
    const section = { label: "Command", text: "curl -s https://example.com" };
    assert.equal(sectionKey(section), sectionKey({ ...section }));
    assert.equal(sectionKey(section), sectionKey(section));
  });

  it("changes when the text or the label changes", () => {
    const base = { label: "Command", text: "curl -s https://example.com" };
    assert.notEqual(sectionKey(base), sectionKey({ ...base, text: "curl -s https://other.example" }));
    assert.notEqual(sectionKey(base), sectionKey({ ...base, label: "Output" }));
  });

  it("carries the label so keys stay readable in devtools", () => {
    assert.match(sectionKey({ label: "Tool output", text: "hello" }), /^Tool output:/);
  });
});
