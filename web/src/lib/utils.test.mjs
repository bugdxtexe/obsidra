import { safeHttpUrl } from "./utils.ts";
import assert from "node:assert/strict";
import { describe, it } from "node:test";

describe("safeHttpUrl", () => {
  it("allows http and https URLs", () => {
    assert.equal(safeHttpUrl("https://example.com/a?b=1"), "https://example.com/a?b=1");
    assert.equal(safeHttpUrl("http://127.0.0.1:8787/api"), "http://127.0.0.1:8787/api");
    assert.equal(safeHttpUrl("  https://example.com/x  "), "https://example.com/x");
  });

  it("rejects scriptable and non-http schemes", () => {
    for (const value of [
      "javascript:alert(1)",
      "JaVaScRiPt:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "vbscript:msgbox(1)",
      "file:///etc/passwd",
      "blob:https://example.com/1234",
      "ftp://example.com/file",
    ]) {
      assert.equal(safeHttpUrl(value), null, value);
    }
  });

  it("rejects empty, relative and malformed values", () => {
    for (const value of ["", "   ", "/local/path", "//evil.example/x", "example.com", null, undefined, 42]) {
      assert.equal(safeHttpUrl(value), null, String(value));
    }
  });
});
