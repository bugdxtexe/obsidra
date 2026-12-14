// network-observer.js — PASSIVE network observer (Obsidra hook library).
//
// Hooks request-construction seams and logs {kind, url, method} lines prefixed
// OBSIDRA_OBSERVE:. No TLS unpinning, no request mutation, no body/header
// consumption, no response reading. Output is diagnostic only (which hosts the
// app tried to build requests for, and how) — it is NOT plaintext evidence:
// bodies and headers are never captured here, and URLs may embed query tokens,
// so redact before quoting in a report. For traffic content use the recording
// proxy; for pinning bypass use okhttp-unpin.js / trustmanager-unpin.js.
//
// Ported from Biaz defaults/network-observer.js (BAIZ_OBSERVE -> OBSIDRA_OBSERVE).
Java.perform(function () {
  function emit(x) { console.log('OBSIDRA_OBSERVE:' + JSON.stringify(x)); }
  let installed = 0;
  try {
    const URL = Java.use('java.net.URL');
    const open = URL.openConnection.overload();
    open.implementation = function () { const result = open.call(this); emit({kind: 'request', url: this.toString(), method: 'OBSERVE'}); return result; };
    installed++;
  } catch (_) {}
  try {
    const Builder = Java.use('okhttp3.Request$Builder');
    const build = Builder.build.overload();
    build.implementation = function () { const request = build.call(this); emit({kind: 'request', url: request.url().toString(), method: request.method()}); return request; };
    installed++;
  } catch (_) {}
  emit({kind: installed ? 'ready' : 'unsupported', adapters: installed});
});
