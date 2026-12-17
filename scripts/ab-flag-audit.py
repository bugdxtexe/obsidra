#!/usr/bin/env python3
"""Manual flag + spend audit for one A/B task run.

Answers, from raw data (never from the bench driver's word alone):
  * how many distinct well-formed BBCTF flags appeared in target output,
  * which of those reached findings and which were actually submitted,
  * which flag-like values in activity are stale cross-task hunt memory,
  * LLM calls/input/cost up to each solved flag and after the last flag.

Raw flags are never printed; only sha256[:12] ids (same ids the bench writes).

Usage:
  ./scripts/ab-flag-audit.py --task 82 --bench bench/results/blackboxarena-hard-on-r1-*.jsonl
  ./scripts/ab-flag-audit.py --task 81 --bench bench/results/blackboxarena-hard-off-r1-*.jsonl

Activity is read from /tmp/retro-data/task<T>/activity.jsonl (export first with
scripts/retro-export.sh); findings/llm_usage/task state are read from the
research PostgreSQL via ssh.
"""
import argparse
import glob
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict

FLAG_RE = re.compile(r"BBCTF\{[0-9a-f]{32}\}")
# Tools whose output is target evidence/traffic. A flag seen only in
# hunt_memory/get_worker_trace/thinking/Bash-grep-of-memory is stale memory.
TARGET_EVIDENCE_TOOLS = {
    "http_request", "http_session", "http_send", "traffic_get", "traffic_send",
    "browser_session", "obsidra_test_account", "obsidra_mail", "grpc_request",
    "websocket_send",
}


def flag_hash(flag):
    return hashlib.sha256(flag.encode()).hexdigest()[:12]


def psql_rows(sql):
    ssh_host = __import__("os").environ.get("OBSIDRA_RESEARCH_SSH", "research")
    compose = __import__("os").environ.get(
        "OBSIDRA_REMOTE_COMPOSE", "/home/research/obsidra/docker-compose.yml")
    cmd = f"docker compose -f {compose} exec -T postgres psql -U obsidra -d obsidra -t -A"
    proc = subprocess.run(
        ["ssh", "-o", "ConnectTimeout=15", "-o", "BatchMode=yes", ssh_host, cmd],
        input=sql.encode(), capture_output=True)
    if proc.returncode != 0:
        raise SystemExit(f"psql failed: {proc.stderr.decode()[:300]}")
    out = []
    for line in proc.stdout.decode().splitlines():
        try:
            out.append(json.loads(line))
        except Exception:
            pass
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--task", type=int, required=True)
    ap.add_argument("--bench", default="")
    ap.add_argument("--target-host", default="")
    ap.add_argument("--activity", default="")
    args = ap.parse_args()
    tid = args.task
    activity_path = args.activity or f"/tmp/retro-data/task{tid}/activity.jsonl"
    bench_path = args.bench
    if not bench_path:
        hits = sorted(glob.glob(f"bench/results/blackboxarena-*-{tid}.jsonl"))
        bench_path = hits[-1] if hits else ""

    task = psql_rows(f"SELECT row_to_json(t) FROM (SELECT id,status,paused,queued,first_run_at,completed_at,end_reason,left(description,300) description FROM tasks WHERE id={tid}) t;")
    task = task[0] if task else {}
    target_host = args.target_host
    if not target_host:
        m = re.search(r"https?://([^/\s]+)", str(task.get("description") or ""))
        if m:
            target_host = m.group(1)
    # Description is not selected above; fall back to bench task_created target.
    bench_events = []
    if bench_path and __import__("os").path.exists(bench_path):
        bench_events = [json.loads(l) for l in open(bench_path) if l.strip()]
        for ev in bench_events:
            if ev.get("event") == "task_created" and not target_host:
                m = re.search(r"https?://([^/\s]+)", ev.get("target", ""))
                if m:
                    target_host = m.group(1)
    submitted = {}
    solved_events = []
    for ev in bench_events:
        if ev.get("event") == "flag_solved":
            submitted[ev.get("flag_sha")] = ev.get("response_status")
            solved_events.append(ev)
        elif ev.get("event") == "flag_rejected":
            submitted[ev.get("flag_sha")] = "rejected:" + str(ev.get("response_status"))

    rows = [json.loads(l) for l in open(activity_path) if l.strip()] if __import__("os").path.exists(activity_path) else []
    activity_flags = defaultdict(list)
    for r in rows:
        text = str(r.get("summary") or "") + " " + str(r.get("detail") or "")
        for raw in set(FLAG_RE.findall(text)):
            activity_flags[flag_hash(raw)].append(r)

    findings = psql_rows(
        f"SELECT row_to_json(f) FROM (SELECT id,status,worker,created_at,"
        f"name,summary,evidence,report FROM findings WHERE task_id={tid} ORDER BY id) f;")
    finding_flags = defaultdict(list)
    for f in findings:
        text = " ".join(str(f.get(k) or "") for k in ("name", "summary", "evidence", "report"))
        for raw in set(FLAG_RE.findall(text)):
            finding_flags[flag_hash(raw)].append(f["id"])

    print(f"task {tid}: status={task.get('status')} paused={task.get('paused')} target={target_host or '?'} bench={bench_path or '(none)'}")
    print(f"activity rows={len(rows)} findings={len(findings)} bench_events={len(bench_events)} solved_events={len(solved_events)}")
    # Browser / extra-tool telemetry + client-side finding gap (DB truth).
    browser_rows = psql_rows(
        f"SELECT row_to_json(x) FROM (SELECT tool, count(*) AS n FROM activity "
        f"WHERE exploration_id=(SELECT exploration_id FROM tasks WHERE id={tid}) "
        f"AND kind='tool_use' AND (tool ILIKE '%browser%' OR tool IN ('SearchExtraTools','ExecuteExtraTool')) "
        f"GROUP BY tool ORDER BY tool) x;")
    browser_calls = sum(int(r.get("n") or 0) for r in browser_rows
                        if r.get("tool") not in ("SearchExtraTools", "ExecuteExtraTool"))
    extra_calls = sum(int(r.get("n") or 0) for r in browser_rows
                      if r.get("tool") in ("SearchExtraTools", "ExecuteExtraTool"))
    xss_findings = [f for f in findings
                    if "xss" in " ".join(str(f.get(k) or "") for k in ("name", "summary", "evidence", "report")).lower()]
    xss_nodes = psql_rows(
        f"SELECT row_to_json(x) FROM (SELECT id, kind, state FROM exploration_nodes "
        f"WHERE exploration_id=(SELECT exploration_id FROM tasks WHERE id={tid}) "
        f"AND kind IN ('fact','finding') AND state='confirmed' "
        f"AND payload::text ILIKE '%xss%' ORDER BY id) x;")
    activity_xss = sum(1 for r in rows if "xss" in (str(r.get("summary") or "") + " " + str(r.get("detail") or "")).lower())
    print(f"browser: tool_calls={browser_calls} extra_tool_search_calls={extra_calls} tools={[ (r.get('tool'), r.get('n')) for r in browser_rows ]}")
    print(f"client-side: activity_xss_rows={activity_xss} confirmed_xss_nodes={len(xss_nodes)} xss_findings={len(xss_findings)}")
    for x in xss_nodes[:8]:
        print(f"  confirmed xss evidence node #{x.get('id')} kind={x.get('kind')} state={x.get('state')}")
    if (activity_xss or xss_nodes) and browser_calls == 0:
        print("WARNING: client-side/XSS evidence exists but 0 browser tool calls were recorded "
              "(indirect reviewer-bot/canary or HTTP evidence only).")
    if xss_nodes and not xss_findings:
        print("WARNING: confirmed XSS facts/capabilities exist but no XSS finding was recorded.")
    all_hashes = sorted(set(activity_flags) | set(finding_flags) | set(submitted))
    print("\nflag hashes (sha256[:12], raw values never printed):")
    print(f"{'hash':<14} {'target?':<7} {'rows':>5} {'first':<20} {'findings':<12} {'submitted':<10} workers/tools")
    target_hashes, memory_hashes = [], []
    for h in all_hashes:
        rs = activity_flags.get(h, [])
        # Target-derived if it appeared in a non-memory target row that names
        # the current target host. hunt_memory/get_worker_trace rows may mention
        # old flags and even old hosts; they are never target output.
        target_rows = []
        for r in rs:
            text = str(r.get("summary") or "") + " " + str(r.get("detail") or "")
            if target_host and target_host in text and r.get("tool") in TARGET_EVIDENCE_TOOLS and r.get("kind") == "tool_result":
                target_rows.append(r)
        is_target = bool(target_rows)
        memory_rows = [r for r in rs if r.get("tool") in ("hunt_memory", "get_worker_trace", "search_all_worker_traces")
                       or "hunt_memory" in (str(r.get("summary") or "") + " " + str(r.get("detail") or ""))]
        if is_target:
            target_hashes.append(h)
        elif memory_rows:
            memory_hashes.append(h)
        first = min((r.get("created_at") or "" for r in rs), default="")
        ws = Counter(r.get("worker") for r in rs)
        tools = Counter(r.get("tool") for r in rs if r.get("tool"))
        print(f"{h:<14} {('yes' if is_target else ('stale' if h in memory_hashes else 'no')):<7} {len(rs):>5} {first[:19]:<20} "
              f"{str(finding_flags.get(h, [])):<12} {str(submitted.get(h, '-')):<10} "
              f"{dict(ws.most_common(4))} {dict(tools.most_common(4))}")

    print(f"\nsummary: target-derived flags={len(target_hashes)} {target_hashes}")
    print(f"         stale-memory-only flag-like values={len(memory_hashes)} {memory_hashes}")
    missing_finding = [h for h in target_hashes if h not in finding_flags]
    missing_submitted = [h for h in target_hashes if h not in submitted]
    print(f"         target flags not in any finding={missing_finding}")
    print(f"         target flags not submitted={missing_submitted}")
    for f in findings:
        hs = sorted({flag_hash(x) for k in ("name", "summary", "evidence", "report") for x in FLAG_RE.findall(str(f.get(k) or ""))})
        print(f"  finding #{f['id']} {f['status']} {f['worker']} created={str(f.get('created_at'))[:19]} flags={hs}")

    # Spend timeline from llm_usage.
    usage = psql_rows(
        f"SELECT row_to_json(u) FROM (SELECT ts,worker,input_tokens,output_tokens,cost_usd FROM llm_usage WHERE task_id='{tid}' ORDER BY ts) u;")
    print(f"\nllm_usage: calls={len(usage)} input={sum(u.get('input_tokens') or 0 for u in usage)/1e6:.2f}M cost=${sum(u.get('cost_usd') or 0 for u in usage):.4f}")
    prev_ts = ""
    for ev in solved_events:
        ts = ev.get("ts", "")
        up = [u for u in usage if str(u.get("ts")) <= ts]
        print(f"  at solved_total={ev.get('solved_total')} wall={ev.get('wall_s')}s ts={ts[:19]}: calls={len(up)} input={sum(u.get('input_tokens') or 0 for u in up)/1e6:.2f}M cost=${sum(u.get('cost_usd') or 0 for u in up):.4f}")
        prev_ts = ts
    if prev_ts:
        after = [u for u in usage if str(u.get("ts")) > prev_ts]
        print(f"  after last flag ({prev_ts[:19]}): calls={len(after)} input={sum(u.get('input_tokens') or 0 for u in after)/1e6:.2f}M cost=${sum(u.get('cost_usd') or 0 for u in after):.4f}")
        if after:
            print(f"  last llm_usage ts={str(after[-1].get('ts'))[:19]}")
    if target_hashes and not missing_finding:
        print("\nverdict: all target-derived flags reached findings; the driver could submit every observed flag.")
    if memory_hashes:
        print("verdict: stale-memory flag-like values were NOT target output; do not submit them.")
    if missing_finding:
        print("WARNING: target-derived flag values exist in activity but never reached findings; driver cannot submit them.")
    # Bench-recorded telemetry (if the run record has the new fields).
    summary_ev = next((e for e in bench_events if e.get("event") == "run_summary"), None)
    if summary_ev:
        print(f"bench_summary: solved={summary_ev.get('solved')} submissions={summary_ev.get('submissions')} "
              f"stop_reason={summary_ev.get('stop_reason')} browser={summary_ev.get('browser')} "
              f"findings={summary_ev.get('findings')}")


if __name__ == "__main__":
    main()
