package browser

import (
	"context"
	"encoding/json"
	"testing"
)

func TestClassifyEvaluateReadOnlyShape(t *testing.T) {
	readonly := []string{
		// The screenshot case: enumerate create-account inputs (task 67).
		`() => { const inputs = [...document.querySelectorAll('input')].map(i=>({id:i.id,name:i.name,type:i.type,ph:i.placeholder,cls:i.className})); const app=document.querySelector('app-create-account'); return {inputs, dataset: app? Object.assign({}, app.dataset):null, recaptchaSitKey: window.FF && window.FF.recaptchaSiteKey, grecaptcha: typeof window.grecaptcha, ent: !!(window.grecaptcha&&window.grecaptcha.enterprise)}; }`,
		`() => document.title`,
		`() => { return [...document.querySelectorAll('a')].map(a => a.href); }`,
		`() => localStorage.getItem('theme')`,
		`() => { const out = []; for (const el of document.querySelectorAll('input')) { out.push(el.name); } return out; }`,
		`() => { let n = document.querySelectorAll('form').length; n++; return n; }`,
		`(sel) => document.querySelectorAll(sel).length`,
		`() => { const d = {}; d.x = 1; return d; }`,
		`() => new URL(location.href).hostname`,
		`() => window.location.pathname`,
		`() => { return {w: innerWidth, h: innerHeight, ua: navigator.userAgent}; }`,
	}
	for _, code := range readonly {
		if sensitive, reasons := ClassifyEvaluate(code); sensitive {
			t.Errorf("want read-only, flagged sensitive (%v): %s", reasons, code)
		}
		if !EvaluateReadOnlyShape(code) {
			t.Errorf("EvaluateReadOnlyShape=false for read-only: %s", code)
		}
	}

	sensitive := []string{
		`() => fetch('/api/me')`,
		`() => window.fetch('/api')`,
		`() => { const x = new XMLHttpRequest(); x.open('GET','/'); }`,
		`() => document.cookie`,
		`() => { document.cookie = 'a=b'; }`,
		`() => localStorage.setItem('k','v')`,
		`() => sessionStorage.removeItem('k')`,
		`() => { document.body.innerHTML = '<p>x</p>'; }`,
		`() => { document.querySelector('form').submit(); }`,
		`() => { document.querySelector('button').click(); }`,
		`() => { location.href = 'https://evil.example/'; }`,
		`() => app.dataset.x = 1`,
		`() => { const el = document.createElement('div'); document.body.appendChild(el); }`,
		`() => eval('1+1')`,
		`() => new Function('return 1')()`,
		`() => setTimeout(() => fetch('/x'), 10)`,
		`() => window["fetch"]('/api')`,
		`() => window['loc' + 'ation'].href = '/x'`,
		`() => import('/evil.js')`,
		`() => { const a = document.querySelectorAll('a'); a[0].remove(); }`,
		`() => { document.addEventListener('click', () => {}); }`,
		`() => navigator.sendBeacon('/x', 'd')`,
		`() => { delete window.FF; }`,
		`() => { items.push(document.title); }`,              // push on non-local receiver
		``,                                                   // empty: fail-closed
		`() => { const s = "\\u0066etch('/x')"; return s; }`, // unicode escape: fail-closed
	}
	for _, code := range sensitive {
		if ok := EvaluateReadOnlyShape(code); ok {
			t.Errorf("want sensitive, classified read-only: %s", code)
		}
	}
}

func TestEvaluateArgumentsReadOnlyExtraction(t *testing.T) {
	if !EvaluateArgumentsReadOnly(json.RawMessage(`{"function":"() => document.title"}`)) {
		t.Fatal("read-only function arg must pass")
	}
	if EvaluateArgumentsReadOnly(json.RawMessage(`{"function":"() => fetch('/x')"}`)) {
		t.Fatal("fetch function arg must be sensitive")
	}
	// Fail-closed shapes: missing/empty/non-string function.
	for _, meta := range []string{`{}`, ``, `{"function":""}`, `{"function":123}`, `not json`} {
		if EvaluateArgumentsReadOnly(json.RawMessage(meta)) {
			t.Fatalf("metadata %q must fail closed (sensitive)", meta)
		}
	}
}

// Read-only evaluate auto-mints under auto-approve; mutating evaluate still
// takes the human path even with the setting on.
func TestAuthorizeEvaluateClassifierGate(t *testing.T) {
	fake := newFakeApprovalDeps()
	fake.leases[7] = fakeLeaseRow{status: "active"}
	deps := fake.deps()
	deps.AutoApprove = func(string, json.RawMessage) bool { return true }
	flow, err := NewApprovalFlow(deps)
	if err != nil {
		t.Fatal(err)
	}
	ro := json.RawMessage(`{"function":"() => { return [...document.querySelectorAll('input')].map(i=>i.name); }"}`)
	d := flow.Authorize(context.Background(), 7, "browser_evaluate", ro)
	if !d.Allowed || d.Token == "" {
		t.Fatalf("read-only evaluate under auto-approve = %+v, want allowed token", d)
	}
	// Mutating evaluate: fresh flow (pending state cleared by new lease row).
	fake.leases[7] = fakeLeaseRow{status: "active"}
	flow2, _ := NewApprovalFlow(deps)
	mut := json.RawMessage(`{"function":"() => fetch('/api/me')"}`)
	d2 := flow2.Authorize(context.Background(), 7, "browser_evaluate", mut)
	if d2.Allowed || d2.Outcome != OutcomeApprovalRequired {
		t.Fatalf("mutating evaluate under auto-approve = %+v, want APPROVAL_REQUIRED", d2)
	}
	// run_code_unsafe / file_upload remain unconditionally excluded.
	for _, action := range []string{"browser_run_code_unsafe", "browser_file_upload"} {
		fake.leases[7] = fakeLeaseRow{status: "active"}
		f3, _ := NewApprovalFlow(deps)
		d3 := f3.Authorize(context.Background(), 7, action, json.RawMessage(`{}`))
		if d3.Allowed || d3.Outcome != OutcomeApprovalRequired {
			t.Fatalf("%s under auto-approve = %+v, want APPROVAL_REQUIRED", action, d3)
		}
	}
	if AutoApproveExcluded("browser_evaluate") {
		t.Fatal("browser_evaluate must leave the unconditional exclusion set (classifier-gated instead)")
	}
	if !AutoApproveExcluded("browser_run_code_unsafe") || !AutoApproveExcluded("browser_file_upload") {
		t.Fatal("run_code_unsafe/file_upload must stay excluded")
	}
}
