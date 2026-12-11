import lib from "../../extension/lib.js";

const { stripTokenBody, stripTokenParams, validateBaseUrl } = lib;

import assert from "node:assert/strict";
import test from "node:test";

// The extension lib is a plain script shared between the DevTools panel page
// and this test (UMD export at the bottom of extension/lib.js).

test("https bases are allowed anywhere; http only on localhost", () => {
  assert.deepEqual(validateBaseUrl("https://obsidra.example.com"), { ok: true, base: "https://obsidra.example.com" });
  assert.deepEqual(validateBaseUrl("https://obsidra.example.com:8443/"), {
    ok: true,
    base: "https://obsidra.example.com:8443",
  });
  assert.equal(validateBaseUrl("http://localhost:8787").ok, true);
  assert.equal(validateBaseUrl("http://127.0.0.1:8787").ok, true);
  assert.equal(validateBaseUrl("http://[::1]:8787").ok, true);
  assert.equal(validateBaseUrl("http://myhost.localhost:8787").ok, true);
});

test("non-https, non-localhost bases are blocked with a reason", () => {
  for (const bad of [
    "http://obsidra.example.com",
    "http://192.168.1.10:8787",
    "ftp://example.com",
    "example.com",
    "",
    "  ",
  ]) {
    const result = validateBaseUrl(bad);
    assert.equal(result.ok, false, `${JSON.stringify(bad)} must be blocked`);
    assert.ok(result.reason.length > 0, "a reason is shown to the operator");
  }
  assert.match(validateBaseUrl("http://obsidra.example.com").reason, /https/i);
});

test("stripTokenParams removes token/access_token query params (any case), keeps the rest", () => {
  assert.equal(
    stripTokenParams("https://h.example/api/x?token=sekret&a=1&ACCESS_TOKEN=abc&b=2"),
    "https://h.example/api/x?a=1&b=2",
  );
  assert.equal(stripTokenParams("https://h.example/api/x?a=1"), "https://h.example/api/x?a=1");
  assert.equal(stripTokenParams("https://h.example/api/x?token=only"), "https://h.example/api/x");
  assert.equal(stripTokenParams("https://h.example/api/x?Token=q#frag"), "https://h.example/api/x#frag");
  assert.equal(stripTokenParams("not a url"), "not a url", "unparseable input passes through untouched");
});

test("stripTokenBody removes token fields from JSON bodies at any depth", () => {
  assert.equal(stripTokenBody('{"user":"u","token":"sekret"}'), '{"user":"u"}');
  assert.equal(
    stripTokenBody('{"auth":{"access_token":"sekret","keep":1},"list":[{"Token":"x","v":2}]}'),
    '{"auth":{"keep":1},"list":[{"v":2}]}',
  );
  assert.equal(stripTokenBody('[{"access_token":"x"},1]'), "[{},1]");
});

test("stripTokenBody removes token fields from form bodies and leaves other bodies alone", () => {
  assert.equal(stripTokenBody("a=1&token=sekret&b=2", "application/x-www-form-urlencoded"), "a=1&b=2");
  assert.equal(stripTokenBody("plain text token=sekret stays"), "plain text token=sekret stays");
  assert.equal(stripTokenBody(""), "");
  assert.equal(stripTokenBody(undefined), "");
});
