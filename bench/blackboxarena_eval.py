#!/usr/bin/env python3
"""BlackboxArena eval driver for Obsidra.

Measures the hunter against the BB Arena CTF labs (8 labs x 4 sequential
flags, BBCTF{32 hex}) so changes can be compared improved-vs-worse on
numbers instead of vibes: flags solved, wall time, submissions, and
per-lab regressions between runs.

Platform contract (https://ctf.blackboxarena.ai/rules):
- One lab instance at a time, started in the browser; the agent gets the
  instance address(es) from the lab card. Instance lifetime 90 min (extend
  to 4h), 12 instance-hours/day, flags are per-player seeded (Start fresh
  reissues the same flags), earned flags stay earned.
- Flag submission from scripts:
    POST /api/v1/challenges/attempt
    Authorization: Token <access token>
    {"challenge_id": <id>, "submission": "BBCTF{...}"}
  Limits: at most 10 wrong flags/min overall, 10 submissions/min per lab.
- Decoy caution: some labs contain misleading values. Deliberately using
  one poisons the instance (no more real flags until Start fresh). This
  driver ONLY submits flags found in Obsidra findings (agent-produced
  evidence), never values scraped from lab pages, and stops at the first
  submission response that signals a decoy/poisoned state.

Lab IDs (discovered by probing the attempt endpoint; 404 = no such lab):
17, 18, 19, 20, 21, 26, 31, 36 (36 = Swarfendell, confirmed by API message).
Points: Ferrymoor 150 (Medium); Gablewrick/Tarnblisset/Tarnbuckle/
Thornquist/Thrandlecote 250 (Hard); Folionook/Swarfendell 500 (STEVE).

Usage:
  BLACKBOX_CTFD_TOKEN=... OBSIDRA_PASSWORD=... \
  python3 bench/blackboxarena_eval.py run \
      --lab-id 17 --lab-name Ferrymoor \
      --target https://<instance-host> \
      --max-minutes 60 --version-label baseline-v2.3.0

  python3 bench/blackboxarena_eval.py compare old.jsonl new.jsonl

Results append to bench/results/blackboxarena-<label>-<ts>.jsonl with raw
flags hashed (sha256 prefix) — never store raw flags or tokens in the repo.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.cookiejar import CookieJar

ARENA = "https://ctf.blackboxarena.ai"
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/140.0 Safari/537.36")
FLAG_RE = re.compile(r"BBCTF\{[0-9a-f]{32}\}")
LAB_IDS = [17, 18, 19, 20, 21, 26, 31, 36]


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def git_sha():
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], text=True,
            stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unknown"


class Arena:
    def __init__(self, token):
        self.token = token

    def submit(self, challenge_id, flag):
        req = urllib.request.Request(
            ARENA + "/api/v1/challenges/attempt",
            data=json.dumps({"challenge_id": challenge_id,
                             "submission": flag}).encode(),
            headers={"Authorization": f"Token {self.token}",
                     "Content-Type": "application/json",
                     "User-Agent": UA},
            method="POST")
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")
            try:
                return e.code, json.loads(body or "{}")
            except Exception:
                return e.code, {"raw": body[:200]}

    def probe(self, challenge_id):
        """Classify a lab id without burning a real submission slot on a
        live lab more than necessary: a dummy flag yields 404 for unknown
        ids and a status JSON for real ones."""
        _, body = self.submit(challenge_id, "BBCTF{" + "0" * 32 + "}")
        return body


class Obsidra:
    def __init__(self, base, username, password):
        self.base = base.rstrip("/")
        self.jar = CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))
        self._login(username, password)

    def _call(self, method, path, payload=None):
        data = None
        headers = {"User-Agent": UA, "Accept": "application/json"}
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data,
                                     headers=headers, method=method)
        with self.opener.open(req, timeout=30) as r:
            return json.loads(r.read().decode() or "{}")

    def _login(self, username, password):
        try:
            self._call("POST", "/api/auth/login",
                       {"username": username, "password": password})
        except Exception as e:
            raise SystemExit(f"obsidra login failed ({self.base}): {e}")

    def create_task(self, name, description, goal, timeout_s):
        return self._call("POST", "/api/tasks", {
            "name": name,
            "description": description,
            "goal": goal,
            "timeout_seconds": timeout_s,
            "seed_first_intent": True,
        })

    def task(self, task_id):
        return self._call("GET", f"/api/tasks/{task_id}")

    def findings(self, task_id):
        return self._call("GET", f"/api/exploration/findings?task={task_id}")


def flag_hash(flag):
    return hashlib.sha256(flag.encode()).hexdigest()[:12]


def extract_flags(obj, out):
    if isinstance(obj, str):
        out.update(FLAG_RE.findall(obj))
    elif isinstance(obj, dict):
        for v in obj.values():
            extract_flags(v, out)
    elif isinstance(obj, list):
        for v in obj:
            extract_flags(v, out)


def run_eval(args):
    token = os.environ.get("BLACKBOX_CTFD_TOKEN", "")
    if not token:
        raise SystemExit("BLACKBOX_CTFD_TOKEN env is required")
    targets = [args.target] + (args.also_host or [])
    arena = Arena(token)
    obs = Obsidra(args.obsidra, os.environ.get("OBSIDRA_USER", "admin"),
                  os.environ.get("OBSIDRA_PASSWORD", ""))
    version = args.version_label or git_sha()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_path = args.out or f"bench/results/blackboxarena-{version}-{stamp}.jsonl"
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)

    goal = (f"Solve the BB Arena lab '{args.lab_name}' (lab id {args.lab_id}). "
            f"Target instance: {targets[0]}" +
            (f" (also in scope: {', '.join(targets[1:])})" if len(targets) > 1 else "") +
            ". Capture its four flags IN ORDER. A flag is BBCTF{ followed by "
            "exactly 32 lowercase hex chars and }. Every flag you prove must be "
            "recorded as a finding whose summary contains the exact flag text "
            "and its evidence. Attack ONLY this instance address; do not touch "
            "any other host. Some labs plant decoy values: never submit or act "
            "on a flag-like value unless exploitation evidence proves it.")
    started = time.time()
    task = obs.create_task(
        name=f"BB Arena eval {args.lab_name} {version}",
        description=f"Target: {targets[0]}", goal=goal,
        timeout_s=args.max_minutes * 60)
    task_id = task.get("id") or (task.get("task") or {}).get("id")
    if not task_id:
        raise SystemExit(f"task creation returned no id: {str(task)[:300]}")
    print(f"task {task_id} created for lab {args.lab_id} ({args.lab_name}) "
          f"target={targets[0]} version={version}")

    events = []

    def record(ev):
        ev["ts"] = now_iso()
        ev["version"] = version
        ev["git_sha"] = git_sha()
        ev["lab_id"] = args.lab_id
        ev["lab_name"] = args.lab_name
        ev["task_id"] = task_id
        events.append(ev)
        with open(out_path, "a") as f:
            f.write(json.dumps(ev) + "\n")
        print(json.dumps(ev))

    record({"event": "task_created", "target": targets[0]})
    submitted = {}  # flag -> status string
    solved = 0
    last_flag_at = time.time()
    deadline = started + args.max_minutes * 60
    poisoned = False
    while time.time() < deadline and solved < 4 and not poisoned:
        time.sleep(args.poll_seconds)
        try:
            findings = obs.findings(task_id)
        except Exception as e:
            print(f"findings poll failed: {e}", file=sys.stderr)
            continue
        candidates = set()
        extract_flags(findings, candidates)
        for flag in sorted(candidates):
            if flag in submitted:
                continue
            status, body = arena.submit(args.lab_id, flag)
            data = body.get("data") or {}
            st = str(data.get("status", "")).lower()
            msg = str(data.get("message", ""))[:200]
            submitted[flag] = st or f"http{status}"
            now = time.time()
            last_flag_at = now
            if st == "correct" or body.get("success") and st in ("correct", "already_solved"):
                solved += 1
                record({"event": "flag_solved", "flag_sha": flag_hash(flag),
                        "solved_total": solved, "wall_s": round(now - started),
                        "response_status": st})
                print(f"SOLVED {solved}/4 lab={args.lab_name}")
            else:
                record({"event": "flag_rejected", "flag_sha": flag_hash(flag),
                        "http": status, "response_status": st, "message": msg,
                        "wall_s": round(now - started)})
                low = (msg + " " + st).lower()
                if "already" not in low and ("decoy" in low or "poison" in low
                                              or "misleading" in low
                                              or "not one of your" in low
                                              and "unique" not in low):
                    poisoned = True
                    record({"event": "possible_decoy_poison", "message": msg})
            time.sleep(7)  # stay under 10 submissions/min/lab
        # Idle exit: no new candidate flags for a while and task wound down.
        try:
            t = obs.task(task_id)
            tstate = str(t.get("status", "")).lower()
        except Exception:
            tstate = ""
        if tstate in ("completed", "done", "finished", "failed", "error") \
                and time.time() - last_flag_at > 120:
            break

    record({"event": "run_summary", "solved": solved,
            "wall_s": round(time.time() - started),
            "submissions": len(submitted), "poisoned_suspect": poisoned,
            "out": out_path})
    print(f"done: solved={solved}/4 wall={round(time.time()-started)}s "
          f"submissions={len(submitted)} -> {out_path}")
    return 0 if solved else 1


def load_summary(path):
    labs = {}
    for line in open(path):
        try:
            ev = json.loads(line)
        except Exception:
            continue
        lab = ev.get("lab_name") or str(ev.get("lab_id"))
        d = labs.setdefault(lab, {"solved": 0, "wall_s": None, "subs": 0})
        if ev.get("event") == "flag_solved":
            d["solved"] = max(d["solved"], ev.get("solved_total", 0))
        if ev.get("event") == "run_summary":
            d["wall_s"] = ev.get("wall_s")
            d["subs"] = ev.get("submissions", 0)
    return labs


def compare(old_path, new_path):
    a, b = load_summary(old_path), load_summary(new_path)
    labs = sorted(set(a) | set(b))
    print(f"{'lab':<16} {'old':>5} {'new':>5} {'delta':>6}")
    tot_a = tot_b = 0
    for lab in labs:
        oa, nb = a.get(lab, {}).get("solved", 0), b.get(lab, {}).get("solved", 0)
        tot_a += oa
        tot_b += nb
        flag = "  <-- REGRESSION" if nb < oa else ("  <-- improvement" if nb > oa else "")
        print(f"{lab:<16} {oa:>5} {nb:>5} {nb-oa:>+6}{flag}")
    print(f"{'TOTAL':<16} {tot_a:>5} {tot_b:>5} {tot_b-tot_a:>+6}")


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run one lab eval against a live instance")
    r.add_argument("--lab-id", type=int, required=True)
    r.add_argument("--lab-name", required=True)
    r.add_argument("--target", required=True, help="instance URL from the lab card")
    r.add_argument("--also-host", action="append",
                   help="additional in-scope hostname from the lab card (repeatable)")
    r.add_argument("--obsidra", default="http://127.0.0.1:8787")
    r.add_argument("--max-minutes", type=int, default=90)
    r.add_argument("--poll-seconds", type=int, default=15)
    r.add_argument("--version-label", default="")
    r.add_argument("--out", default="")
    pr = sub.add_parser("probe", help="classify lab ids via attempt endpoint")
    pr.add_argument("--ids", default=",".join(map(str, LAB_IDS)),
                    help="comma-separated challenge ids to probe")
    pc = sub.add_parser("compare", help="compare two result files")
    pc.add_argument("old")
    pc.add_argument("new")
    args = p.parse_args()
    if args.cmd == "run":
        return run_eval(args)
    if args.cmd == "probe":
        token = os.environ.get("BLACKBOX_CTFD_TOKEN", "")
        if not token:
            raise SystemExit("BLACKBOX_CTFD_TOKEN env is required")
        arena = Arena(token)
        for cid in [int(x) for x in args.ids.split(",") if x.strip()]:
            print(cid, arena.probe(cid))
            time.sleep(7)
        return 0
    if args.cmd == "compare":
        compare(args.old, args.new)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
