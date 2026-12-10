#!/usr/bin/env python3
"""Audit the skills library for content that does not fit Obsidra.

Hard failures (exit 1):
  - a skill references a shipped path (scripts/, references/, templates/) that
    does not exist inside its own directory, or a markdown link to a missing file
  - a skill names a host-tool-like identifier (snake_case with a tool verb) that
    is not a registered host tool, a tool parameter, a known data field, or a scoped external-service API name

Warnings (reported, exit 0 unless --strict):
  - HackerOne-style report ids (#1234567) used as if they were citations
  - dollar figures that look like payout claims (shell $1/$2 are ignored)

Tool and field inventories are parsed from the Go source, so the audit follows
the platform instead of a hand-maintained list.  Binaries are the ones baked
into the image (see Dockerfile); a skill may still mention an optional CLI, so
binary usage is not a hard failure.
"""
import argparse, os, re, sys

ROOT = "skills"

KNOWN_HOST_TOOLS = set("""add_company_scope add_hint add_intent add_task_hint add_task_scope analyze_image bind_finding_traffic browser_session confirm_finding_escalation create_custom_tool create_mcp create_skill delete_assets_by_host expand_digest find_finding_candidates get_finding_retest_context get_finding_traffic get_task_graph get_task_node_detail get_task_worker_trace get_worker_output get_worker_trace goal_met graph_overview honeypot_check insert_assets js_pipeline kill_work list_assets list_companies list_facts list_findings list_goals list_llm_profiles list_task_findings list_task_worker_traces list_tasks list_untested_assets node_detail obsidra_test_account pause_task prove_goal recon_run record_fact record_finding_retest_result report_finding search_all_worker_traces search_task_worker_traces set_constraints set_finding_triage set_goals spawn_task steer_work traffic_blob traffic_get traffic_search update_custom_tool update_finding_escalation update_finding_report update_mcp update_skill_file""".split())


HOST_TOOL_RE = re.compile(r'(?:readTool|writeTool|wrTool|writeExpTool)\(\s*"([a-z][a-z0-9_]+)"')
HOST_TOOL_CONST_RE = re.compile(r'(\w+)\s*=\s*"([a-z][a-z0-9_]+)"')
FIELD_RE = re.compile(r'"([a-z][a-z0-9_]+)"\s*:')
POSITIONAL = {"$0", "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9"}
# Third-party service, MCP and framework API methods/fields that are deliberately cited in
# skills but are not Obsidra host tools. Each name is scoped to the skill directories allowed
# to cite it, so a skill cannot smuggle an invented host-tool name behind another skill's
# provider citation. Keep it explicit and grouped by provider.
# token: skill directories allowed to cite it (scoped so one skill cannot hide an invented name in another).
EXTERNAL_API = {
    # sms-gate.app API.
    "get_balance": {"sms-verification"},
    "get_countries": {"sms-verification"},
    "get_prices": {"sms-verification"},
    "get_services": {"sms-verification"},
    "get_status": {"sms-verification"},
    "set_status": {"sms-verification"},
    # 2Captcha MCP tools.
    "list_captcha_types": {"captcha-solving"},
    "search_web": {"captcha-solving"},
    # HackerOne submission API and Chrome DevTools MCP helpers.
    "create_vulnerability_report": {"finding-report-writing", "poc-simplicity"},
    "list_console_messages": {"spa-client-side"},
    # Framework and datastore methods/fields.
    "find_by": {"api-security", "rails", "rails-technologies"},
    "update_column": {"rails"},
    "update_columns": {"rails"},
    "query_depth": {"hasura"},
    "update_mask": {"mass-assignment"},
    "query_string": {"graphql-resolver-injection"},
}

KNOWN_FIELDS = {
    # js_pipeline / js store output
    "js_files", "record_id", "record_status", "file_id", "sha256", "content_type",
    "record_type", "record_types", "record_value", "record_value",
    # recon_run paging
    "search_after", "page_size", "url_template",
    # finding write-back
    "traffic_refs", "evidence_hint_id", "vulnclass", "asset_ids", "parent_ids",
    "expected_payout_usd", "cost_units", "peak_estimate",
    # example credentials, not tools
    "google_api_key", "aws_access_key_id", "private_key",
    # framework helpers mentioned as code
    "get_valid_filename", "send_file", "redirect_uri",
}


def tools():
    found = set(KNOWN_HOST_TOOLS)
    for base, _, files in os.walk("agent"):
        for f in files:
            if not f.endswith(".go") or f.endswith("_test.go"):
                continue
            text = open(os.path.join(base, f), encoding="utf-8", errors="replace").read()
            found.update(HOST_TOOL_RE.findall(text))
            consts = dict(HOST_TOOL_CONST_RE.findall(text))
            for ident in re.findall(r'(?:readTool|writeTool|wrTool|writeExpTool)\(\s*(\w+)\s*,', text):
                if ident in consts:
                    found.add(consts[ident])
    return found


def fields():
    found = set()
    for f in ("agent/tools_insert.go", "agent/tools.go"):
        if os.path.exists(f):
            text = open(f, encoding="utf-8", errors="replace").read()
            found.update(FIELD_RE.findall(text))
    return found | KNOWN_FIELDS


def skill_dirs(scope):
    for d in sorted(os.listdir(ROOT)):
        if scope and d not in scope:
            continue
        if os.path.isfile(os.path.join(ROOT, d, "SKILL.md")):
            yield d


def audit(scope, strict):
    host, fieldset = tools(), fields()
    hard, warn = [], []

    def add(bucket, skill, kind, detail):
        bucket.append((skill, kind, detail))

    for d in skill_dirs(scope):
        base = os.path.join(ROOT, d)
        path = os.path.join(base, "SKILL.md")
        text = open(path, encoding="utf-8").read()

        for m in re.finditer(r"\[[^\]]+\]\(([A-Za-z0-9_./-]+\.(?:md|py|sh|js|json|yaml|yml|txt))(?:#[^)]*)?\)", text):
            target = m.group(1)
            if target.startswith(("http://", "https://", "mailto:")) or target == "SKILL.md":
                continue
            if not os.path.exists(os.path.join(base, target)) and not os.path.exists(target):
                add(hard, d, "missing-linked-file", target)

        for rel in re.findall(r"`((?:scripts|references|templates)/[A-Za-z0-9_./-]+)`", text):
            if not os.path.exists(os.path.join(base, rel)):
                add(hard, d, "missing-shipped-path", rel)

        verbs = {"add","get","list","set","search","record","report","update","insert","delete",
                 "create","prove","goal","kill","steer","bind","expand","confirm","analyze",
                 "find","honeypot","pause","spawn","traffic","recon","js","attack","run",
                 "capture","fetch","query","harvest","extract","spider","build","check"}
        for tok in set(re.findall(r"`([a-z][a-z0-9]*(?:_[a-z0-9]+)+)`", text)):
            allowed = EXTERNAL_API.get(tok)
            if tok in host or tok in fieldset or (allowed and d in allowed):
                continue
            if tok.split("_")[0] not in verbs:
                continue
            # API methods and framework helpers are written as calls, not tools
            if re.search(r"(?:[.>]|\b)" + re.escape(tok) + r"\s*\(", text):
                continue
            add(hard, d, "unknown-host-tool", tok)

        for m in re.finditer(r"#\d{6,}", text):
            add(warn, d, "report-id", m.group(0))
        for m in re.finditer(r"\$[0-9][0-9.,]*[KM]?\b", text):
            if m.group(0) in POSITIONAL or "$0" == m.group(0):
                continue
            if re.fullmatch(r"\$[0-9]", m.group(0)):
                continue  # shell positional argument
            add(warn, d, "payout-figure", m.group(0))

    for bucket, label in ((hard, "HARD"), (warn, "WARN")):
        for skill, kind, detail in bucket:
            print(f"{label} {skill}: {kind}: {detail}")
    print(f"hard={len(hard)} warn={len(warn)}")
    return 1 if hard or (strict and warn) else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("skills", nargs="*", help="skill directory names (default: all)")
    ap.add_argument("--strict", action="store_true", help="fail on warnings too")
    a = ap.parse_args()
    sys.exit(audit(set(a.skills), a.strict))


if __name__ == "__main__":
    main()
