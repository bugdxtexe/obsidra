#!/usr/bin/env python3
"""DKLabs Arena eval driver for Obsidra.

Measures the hunter against DKLabs Arena labs (110 labs x 4 sequential flags,
DKCTF{...}) so changes can be compared improved-vs-worse on numbers instead of
vibes: flags solved, wall time, submissions, and per-lab regressions.

Platform contract (https://arena.dk95.org:8443/docs):
- Bearer-token API under /api/v1. Keep the token in DKLABS_TOKEN, never in the
  repo. The public host uses a self-signed certificate; set DKLABS_INSECURE=1
  or pass --insecure for this lab.
- GET /labs lists all labs. POST /labs/<lab>/deploy starts or reuses an
  instance; GET /labs/<lab>/status reports progress and TTL; POST
  /labs/<lab>/extend adds 30 min when <=60 min remain (max 4 h); POST
  /labs/<lab>/stop removes the instance.
- POST /labs/<lab>/submit {"flag":"DKCTF{...}"} returns
  result ok | wrong | out_of_order | already_solved.
- Every running instance exposes url, vhost_url and raw_url. raw_url is a
  different host:port and is required by some labs (Host-header logins, path
  canonicalisation, raw-socket desync, byte oracles), so all three are added to
  the Obsidra task scope.
- Flags are per account+lab and progress persists across reset/stop. A rerun
  on the same account+lab therefore returns already_solved, which compare
  treats as non-authoritative evidence.

Usage:
  export DKLABS_TOKEN=...
  export OBSIDRA_PASSWORD=...
  export DKLABS_INSECURE=1
  python3 bench/dklabs_eval.py labs --difficulty medium
  python3 bench/dklabs_eval.py run --lab quarryside \
      --max-minutes 60 --version-label baseline
  python3 bench/dklabs_eval.py compare old.jsonl new.jsonl

Results append to bench/results/dklabs-<label>-<ts>.jsonl with raw flags hashed
(sha256 prefix) — never store raw flags or tokens in the repo.
"""
import argparse
import hashlib
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.cookiejar import CookieJar

DEFAULT_BASE_URL = "https://arena.dk95.org:8443"
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/140.0 Safari/537.36")
# DKCTF flags are server-validated opaque tokens. Keep the pattern broad enough
# for the live seed while excluding the literal documentation placeholder
# DKCTF{...} (three dots is below the minimum token length).
FLAG_RE = re.compile(r"DKCTF\{[A-Za-z0-9_+/=-]{8,256}\}")


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def git_sha():
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], text=True,
            stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unknown"


def env_truthy(name):
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def token_from_env():
    for name in ("DKLABS_TOKEN", "DKLABS_API_TOKEN", "DKLABS_ACCESS_TOKEN"):
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""


def normalize_base_url(base_url):
    value = str(base_url or "").strip().rstrip("/")
    if not value:
        raise SystemExit("DKLabs base URL is required")
    if "://" not in value:
        value = "https://" + value
    if not value.endswith("/api/v1"):
        value += "/api/v1"
    return value


def make_ssl_context(insecure=False, ca_cert=""):
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if ca_cert:
        try:
            return ssl.create_default_context(cafile=ca_cert)
        except OSError as e:
            raise SystemExit(f"DKLabs CA certificate could not be loaded: {e}")
    return ssl.create_default_context()


def instance_id_of(inst):
    if not isinstance(inst, dict):
        return None
    value = inst.get("id")
    if value in (None, ""):
        value = inst.get("instance")
    return value


def instance_from_payload(body, instance_id=None):
    """Return one instance dict from a deploy/status response."""
    if not isinstance(body, dict):
        return None
    candidates = []
    if isinstance(body.get("instances"), list):
        candidates = [x for x in body["instances"] if isinstance(x, dict)]
    if not candidates and (body.get("url") or body.get("instance")):
        candidates = [body]
    if instance_id is not None:
        for candidate in candidates:
            if str(instance_id_of(candidate)) == str(instance_id):
                return candidate
        return None
    for state in ("running", "starting"):
        for candidate in candidates:
            status = str(candidate.get("status") or body.get("status") or "").lower()
            if status == state and candidate.get("url"):
                return candidate
    for candidate in candidates:
        if candidate.get("url"):
            return candidate
    return candidates[0] if candidates else None


class DKLabs:
    def __init__(self, token, base_url=None, insecure=None, ca_cert=None,
                 timeout=30):
        if not token:
            raise SystemExit("DKLABS_TOKEN env is required")
        self.token = token
        self.base_url = normalize_base_url(
            base_url or os.environ.get("DKLABS_BASE_URL") or DEFAULT_BASE_URL)
        if insecure is None:
            insecure = env_truthy("DKLABS_INSECURE")
        if ca_cert is None:
            ca_cert = os.environ.get("DKLABS_CA_CERT", "")
        self.ssl_context = make_ssl_context(bool(insecure), ca_cert)
        self.timeout = timeout

    def _call(self, method, path, payload=None, timeout=None):
        data = None
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
            "User-Agent": UA,
        }
        if payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        url = self.base_url + path
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(
                    req, timeout=timeout or self.timeout,
                    context=self.ssl_context) as r:
                raw = r.read().decode("utf-8", "replace")
                try:
                    return r.status, json.loads(raw or "{}")
                except Exception:
                    return r.status, {"raw": raw[:500]}
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                return e.code, json.loads(raw or "{}")
            except Exception:
                return e.code, {"raw": raw[:500]}
        except urllib.error.URLError as e:
            reason = str(getattr(e, "reason", e))
            if "CERTIFICATE_VERIFY_FAILED" in reason or "self-signed" in reason.lower():
                raise SystemExit(
                    f"DKLabs TLS verification failed for {self.base_url}: {reason}. "
                    "For the self-signed lab endpoint set DKLABS_INSECURE=1 or "
                    "pass --insecure.")
            raise SystemExit(f"DKLabs request failed ({method} {url}): {reason}")

    def me(self):
        return self._call("GET", "/me")

    def labs(self):
        return self._call("GET", "/labs")

    def scoreboard(self):
        return self._call("GET", "/scoreboard")

    def status(self, slug):
        return self._call("GET", f"/labs/{urllib.parse.quote(slug, safe='')}/status")

    def deploy(self, slug, fresh=False):
        payload = {"fresh": True} if fresh else {}
        return self._call(
            "POST", f"/labs/{urllib.parse.quote(slug, safe='')}/deploy", payload)

    def reset(self, slug):
        return self._call(
            "POST", f"/labs/{urllib.parse.quote(slug, safe='')}/reset", {})

    def extend(self, slug, instance=None):
        payload = {"instance": instance} if instance is not None else {}
        return self._call(
            "POST", f"/labs/{urllib.parse.quote(slug, safe='')}/extend", payload)

    def stop(self, slug, instance=None):
        payload = {"instance": instance} if instance is not None else {}
        return self._call(
            "POST", f"/labs/{urllib.parse.quote(slug, safe='')}/stop", payload)

    def submit(self, slug, flag):
        return self._call(
            "POST", f"/labs/{urllib.parse.quote(slug, safe='')}/submit",
            {"flag": flag})

    def lab_details(self, slug):
        status, body = self.labs()
        if status >= 300:
            raise SystemExit(
                f"DKLabs labs fetch failed: HTTP {status} "
                f"{json.dumps(body)[:300]}")
        if not isinstance(body, dict):
            return {}
        want = str(slug or "").strip().lower()
        for lab in body.get("labs") or []:
            if isinstance(lab, dict) and str(lab.get("lab") or "").strip().lower() == want:
                return lab
        return {}

    def ensure_running(self, slug, fresh=False, instance_id=None, timeout_s=300):
        """Return the running instance, deploying/reusing and waiting as needed."""
        st, body = self.status(slug)
        if st < 300:
            inst = instance_from_payload(body, instance_id)
            state = str((inst or {}).get("status") or body.get("status") or "").lower()
            if not fresh and inst and inst.get("url") and state == "running":
                return inst
            if not fresh and state == "starting":
                deadline = time.time() + timeout_s
                while time.time() < deadline:
                    time.sleep(2)
                    st, body = self.status(slug)
                    if st >= 300:
                        continue
                    inst = instance_from_payload(body, instance_id)
                    state = str((inst or {}).get("status") or body.get("status") or "").lower()
                    if inst and inst.get("url") and state == "running":
                        return inst
                raise SystemExit(
                    f"DKLabs lab {slug} did not reach running within {timeout_s}s")
        st, body = self.deploy(slug, fresh=fresh)
        if st >= 300:
            raise SystemExit(
                f"DKLabs deploy failed for {slug}: HTTP {st} "
                f"{json.dumps(body)[:300]}")
        inst = instance_from_payload(body, instance_id)
        if inst is None:
            raise SystemExit(f"DKLabs deploy returned no instance for {slug}: {body}")
        new_id = instance_id_of(inst)
        deadline = time.time() + timeout_s
        while True:
            state = str(inst.get("status") or body.get("status") or "").lower()
            if inst.get("url") and state == "running":
                return inst
            if time.time() >= deadline:
                break
            time.sleep(2)
            st, body = self.status(slug)
            if st >= 300:
                continue
            inst = instance_from_payload(body, new_id)
            if inst is None:
                continue
        raise SystemExit(
            f"DKLabs lab {slug} did not reach running within {timeout_s}s")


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
        })

    def task(self, task_id):
        return self._call("GET", f"/api/tasks/{task_id}")

    def pause_task(self, task_id):
        return self._call("POST", f"/api/tasks/{task_id}/control",
                          {"action": "pause"})

    def findings(self, task_id):
        return self._call("GET", f"/api/exploration/findings?task={task_id}")

    def finding_detail(self, finding_id):
        return self._call("GET", f"/api/exploration/findings/{finding_id}")

    def findings_full(self, task_id):
        items = self.findings(task_id)
        if isinstance(items, dict):
            items = items.get("findings") or items.get("items") or []
        out = []
        for it in items or []:
            if not isinstance(it, dict):
                continue
            fid = it.get("finding_id") or it.get("id")
            detail = {}
            if fid:
                try:
                    detail = self.finding_detail(fid)
                except Exception as e:
                    print(f"finding detail fetch failed for #{fid}: {e}",
                          file=sys.stderr)
            merged = dict(it)
            if isinstance(detail, dict):
                for k, v in detail.items():
                    if v not in (None, "", [], {}):
                        merged[k] = v
            out.append(merged)
        return out

    def activity(self, task_id, since=0, limit=300):
        return self._call(
            "GET",
            f"/api/exploration/activity?task={task_id}&since={since}&limit={limit}")


def flag_hash(flag):
    return hashlib.sha256(flag.encode()).hexdigest()[:12]


def extract_flags(obj, out):
    if isinstance(obj, str):
        out.update(FLAG_RE.findall(obj))
    elif isinstance(obj, dict):
        for value in obj.values():
            extract_flags(value, out)
    elif isinstance(obj, list):
        for value in obj:
            extract_flags(value, out)


def _norm_target(value):
    """Host[:port] key for dedupe; preserves distinct raw_url ports."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urllib.parse.urlsplit(text)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
        if host and port:
            return f"{host}:{port}"
        return host
    except Exception:
        return text.lower().rstrip("/")


def normalize_scope_hosts(raw_hosts):
    if isinstance(raw_hosts, dict):
        expanded = []
        for key, value in raw_hosts.items():
            if isinstance(value, str):
                expanded.append({"host": value, "name": str(key)})
            elif isinstance(value, dict):
                item = dict(value)
                item.setdefault("name", str(key))
                expanded.append(item)
        raw_hosts = expanded
    entries = []
    seen = set()
    for item in raw_hosts or []:
        if isinstance(item, str):
            host, label, name = item.strip(), "", ""
        elif isinstance(item, dict):
            host = str(
                item.get("host") or item.get("url") or item.get("hostname")
                or item.get("fqdn") or item.get("address") or ""
            ).strip()
            label = str(item.get("label") or "").strip()
            name = str(item.get("name") or "").strip()
        else:
            continue
        key = _norm_target(host)
        if not key or key in seen:
            continue
        seen.add(key)
        if not label:
            label = (name.replace("_", " ").title() + " URL") if name else "Additional in-scope URL"
        entries.append({"host": host, "label": label, "name": name})
    return entries


def instance_scope_hosts(inst):
    if not isinstance(inst, dict):
        return []
    raw = []
    for key, label, name in (
            ("url", "Lab URL", "lab"),
            ("vhost_url", "Vhost URL", "vhost"),
            ("raw_url", "Raw URL", "raw")):
        value = str(inst.get(key) or "").strip()
        if value:
            raw.append({"host": value, "label": label, "name": name})
    return normalize_scope_hosts(raw)


def scope_lines(targets, lab_hosts=None, app_intel=""):
    main = str(targets[0] if targets else "").strip()
    seen = set()
    lines = []
    if main:
        lines.append(f"Target: {main}")
        seen.add(_norm_target(main))
    scope_hosts = []

    def add(host, label, name):
        host = str(host or "").strip()
        key = _norm_target(host)
        if not key or key in seen:
            return
        seen.add(key)
        lines.append(f"{label}: {host}")
        scope_hosts.append({"host": host, "label": label, "name": name})

    for entry in normalize_scope_hosts(lab_hosts or []):
        add(entry["host"], entry["label"], entry["name"])

    extras = []
    for target in targets[1:]:
        target = str(target or "").strip()
        key = _norm_target(target)
        if not target or not key or key in seen:
            continue
        seen.add(key)
        extras.append(target)
        scope_hosts.append({"host": target, "label": "Additional in-scope URL",
                            "name": "additional"})
    if extras:
        lines.append("Additional in-scope hosts: " + ", ".join(extras))

    app_intel = str(app_intel or "").strip()
    if app_intel:
        lines.append("App intel: " + app_intel)
    return lines, scope_hosts


def lab_snapshot(meta, status_body):
    meta = meta if isinstance(meta, dict) else {}
    status_body = status_body if isinstance(status_body, dict) else {}
    solved = status_body.get("solved")
    if not isinstance(solved, list):
        solved = []
    solved_rungs = [x for x in solved if isinstance(x, int)]
    return {
        "slug": str(meta.get("lab") or ""),
        "title": str(meta.get("title") or ""),
        "difficulty": str(meta.get("difficulty") or ""),
        "points_per_flag": meta.get("points_per_flag"),
        "flags": meta.get("total") or 4,
        "solved_rungs": solved_rungs,
        "solved_count": len(solved),
        "points_earned": status_body.get("points_earned", meta.get("points_earned")),
        "description": str(meta.get("description") or ""),
    }


def build_task_payload(args, targets, version, lab_hosts=None, app_intel="",
                       lab_meta=None):
    """The exact POST /api/tasks payload for a DKLabs eval run.

    Target + labeled lab URLs (vhost/raw) + app intel + concise arena rules +
    flag format/count. No vulnerability hints or tool coaching.
    """
    grace = getattr(args, "grace_minutes", 30)
    meta = lab_meta if isinstance(lab_meta, dict) else {}
    lines, _ = scope_lines(targets, lab_hosts=lab_hosts, app_intel=app_intel)
    flags = int(meta.get("total") or 4)
    title = str(meta.get("title") or getattr(args, "lab_name", "")
                or getattr(args, "lab", "")).strip()
    lines.append(
        "Authorized DKLabs Arena CTF instance assigned to this operator. "
        "Rules: attack only this instance; no denial of service; do not attack "
        "the arena platform or other players; flags are earned in order (each "
        "flag opens the way to the next); never submit another player's flags. "
        "If the platform returns 429, back off and retry.")
    lines.append(
        "Flag format: DKCTF{...} — report each exact DKCTF{...} value.")
    lines.append(f"This lab has {flags} flags.")
    description = "\n".join(lines)
    goal = (
        f"Capture all {flags} DKCTF flags (format DKCTF{{...}}) for the DKLabs "
        f"lab at {targets[0]} and report each exact DKCTF{{...}} value."
    )
    return {
        "name": f"DKLabs eval {title} {version}".strip(),
        "description": description,
        "goal": goal,
        "timeout_seconds": (args.max_minutes + grace) * 60,
    }


def resolve_lab_scope(args, client, slug, allow_start):
    """Resolve metadata, target URL, labeled lab URLs and app intel.

    A dry run never deploys. It uses an already-running instance or --target;
    if neither exists it prints a placeholder target so the exact task payload
    can still be inspected without consuming an instance.
    """
    meta = client.lab_details(slug)
    if not meta:
        raise SystemExit(f"unknown DKLabs lab: {slug}")
    try:
        st, status_body = client.status(slug)
    except Exception as e:
        st, status_body = 0, {}
        print(f"instance status fetch failed: {e}", file=sys.stderr)
    if st >= 300:
        print(f"instance status fetch failed: HTTP {st} {str(status_body)[:200]}",
              file=sys.stderr)
    inst = None
    target = str(getattr(args, "target", "") or "").strip()
    if allow_start:
        inst = client.ensure_running(
            slug, fresh=bool(getattr(args, "fresh", False)))
        if not target:
            target = str((inst or {}).get("url") or "").strip()
    else:
        inst = instance_from_payload(status_body)
        state = str((inst or {}).get("status")
                    or (status_body or {}).get("status") or "").lower()
        if not target and inst and state == "running":
            target = str(inst.get("url") or "").strip()
    if not target:
        if getattr(args, "dry_run", False):
            target = "http://<deployed-instance-url>"
            print("no running instance; dry-run uses a placeholder target "
                  "(no instance started)", file=sys.stderr)
        else:
            raise SystemExit(
                "no target: deploy the lab first or pass --target; "
                "use --dry-run to inspect a payload without deploying")
    lab_hosts = instance_scope_hosts(inst)
    app_intel = str(meta.get("description") or "").strip()
    snapshot = lab_snapshot(meta, status_body if isinstance(status_body, dict) else {})
    return target, lab_hosts, app_intel, inst, snapshot, meta


def fetch_findings_with_details(obs, task_id):
    finder = getattr(obs, "findings_full", None)
    if callable(finder):
        return finder(task_id)
    items = obs.findings(task_id)
    if isinstance(items, dict):
        items = items.get("findings") or items.get("items") or []
    detail_fn = getattr(obs, "finding_detail", None)
    if not callable(detail_fn) or not isinstance(items, list):
        return items
    out = []
    for it in items:
        if not isinstance(it, dict):
            continue
        fid = it.get("finding_id") or it.get("id")
        detail = {}
        if fid:
            try:
                detail = detail_fn(fid)
            except Exception as e:
                print(f"finding detail fetch failed for #{fid}: {e}",
                      file=sys.stderr)
        merged = dict(it)
        if isinstance(detail, dict):
            for k, v in detail.items():
                if v not in (None, "", [], {}):
                    merged[k] = v
        out.append(merged)
    return out


def submit_result(body, http_status=200):
    if isinstance(body, dict):
        for key in ("result", "status"):
            value = body.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip().lower()
        data = body.get("data")
        if isinstance(data, dict):
            for key in ("result", "status"):
                value = data.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip().lower()
    return f"http{http_status}" if http_status >= 300 else ""


def submit_message(body):
    if isinstance(body, dict):
        for key in ("message", "error", "detail"):
            value = body.get(key)
            if value not in (None, ""):
                return FLAG_RE.sub("DKCTF{[redacted]}", str(value))[:300]
    return ""


def _record_submission_times(is_solved, now, last_solved_at, last_flag_at):
    return (now if is_solved else last_solved_at), now


def _flag_idle_expired(solved, last_solved_at, flag_idle_minutes, now):
    return (flag_idle_minutes > 0 and solved > 0
            and now - last_solved_at > flag_idle_minutes * 60)


def keepalive_ping(target, timeout=10):
    try:
        with urllib.request.urlopen(target, timeout=timeout) as r:
            r.read(256)
        return True
    except Exception:
        return False


def _soft_idle_expired(now, soft_deadline, last_flag_at, last_activity_at,
                       idle_s=900.0):
    if now < soft_deadline:
        return False
    return ((now - last_flag_at) > idle_s
            and (now - last_activity_at) > idle_s)


def instance_lost_state(pbody, slug, instance_id=None):
    """Classify a DKLabs status payload for this run's lab instance."""
    if not isinstance(pbody, dict):
        return False, ""
    lab = str(pbody.get("lab") or "").strip().lower()
    if lab and lab != str(slug or "").strip().lower():
        return True, "other-lab"
    state = str(pbody.get("status") or "").strip().lower()
    if not state:
        if "instances" in pbody and not pbody.get("instances"):
            return True, "absent"
        return False, ""
    if state in ("running", "starting"):
        inst = instance_from_payload(pbody, instance_id)
        if instance_id is not None and inst is None:
            return True, "absent"
        if state == "running" and inst is None:
            return True, "absent"
        return False, state
    if state in ("not_deployed", "stopped", "stopping", "expired", "deleted",
                 "error", "failed"):
        return True, state
    return False, state


def instance_ttl_left_min(inst, body=None):
    """Return remaining TTL in minutes from an instance/status payload."""
    for source in (inst, body):
        if not isinstance(source, dict):
            continue
        value = source.get("ttl_left_min")
        if value not in (None, ""):
            try:
                return float(value)
            except (TypeError, ValueError):
                pass
        value = source.get("ttl_left")
        if value not in (None, ""):
            try:
                return float(value) / 60.0
            except (TypeError, ValueError):
                pass
    return None


def should_auto_extend(solved, can_extend, at_max_ttl, ttl_left_min=None,
                       elapsed_s=0, since_last_extend_s=None):
    """Extend only after the 60-minute mark while full flags remain unsolved.

    DKLabs allows extension whenever <=60 min remain. Waiting until <=30 min
    remain makes the first extension happen after 60 minutes of a fresh
    90-minute instance, then repeats in 30-minute steps up to the 4-hour cap.
    """
    if solved >= 4 or not can_extend or at_max_ttl:
        return False
    if since_last_extend_s is not None and since_last_extend_s < 30 * 60:
        return False
    if ttl_left_min is not None:
        return ttl_left_min <= 30.0
    return elapsed_s >= 60 * 60


def should_stop_instance(solved, stop_after=False, keep_instance=False):
    """Auto-close after all four flags; --stop-after closes any run end."""
    return bool(stop_after or (solved >= 4 and not keep_instance))


def run_eval(args):
    version = args.version_label or git_sha()
    dry_run = bool(getattr(args, "dry_run", False))
    token = token_from_env()
    if not token:
        raise SystemExit("DKLABS_TOKEN env is required")
    client = DKLabs(
        token,
        base_url=getattr(args, "base_url", "") or None,
        insecure=True if getattr(args, "insecure", False) else None,
        ca_cert=getattr(args, "ca_cert", "") or None,
    )
    obs = None
    if not dry_run:
        # Validate Obsidra login before deploying/reusing an instance.
        obs = Obsidra(args.obsidra, os.environ.get("OBSIDRA_USER", "admin"),
                      os.environ.get("OBSIDRA_PASSWORD", ""))
    slug = str(args.lab).strip().lower()
    allow_start = not dry_run and not getattr(args, "no_auto_start", False)
    target, lab_hosts, app_intel, inst, snapshot, meta = resolve_lab_scope(
        args, client, slug, allow_start)
    args.target = target
    args.lab_name = str(getattr(args, "lab_name", "") or meta.get("title")
                        or slug.title()).strip()
    targets = []
    seen_targets = set()
    for candidate in ([target] + [h["host"] for h in lab_hosts]
                      + list(args.also_host or [])):
        candidate = str(candidate or "").strip()
        key = _norm_target(candidate)
        if candidate and key and key not in seen_targets:
            seen_targets.add(key)
            targets.append(candidate)
    if not targets:
        raise SystemExit("no target: deploy the lab or pass --target")
    payload = build_task_payload(
        args, targets, version, lab_hosts=lab_hosts, app_intel=app_intel,
        lab_meta=meta)
    if dry_run:
        print(json.dumps(payload, indent=2))
        return 0
    inst_id = instance_id_of(inst)
    if inst is not None:
        print(f"instance ready: {inst.get('url')} "
              f"(status={inst.get('status')}, id={inst_id}, "
              f"raw_url={inst.get('raw_url')})")
    if lab_hosts:
        print("scope URLs: " + ", ".join(
            f"{h['label']}={h['host']}" for h in lab_hosts))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_path = args.out or f"bench/results/dklabs-{version}-{stamp}.jsonl"
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)

    started = time.time()
    task = obs.create_task(
        name=payload["name"], description=payload["description"],
        goal=payload["goal"], timeout_s=payload["timeout_seconds"])
    task_id = task.get("id") or (task.get("task") or {}).get("id")
    if not task_id:
        raise SystemExit(f"task creation returned no id: {str(task)[:300]}")
    _, scope_hosts = scope_lines(targets, lab_hosts=lab_hosts,
                                 app_intel=app_intel)
    print(f"task {task_id} created for lab {slug} ({args.lab_name}) "
          f"target={targets[0]} scope_hosts={[h['host'] for h in scope_hosts]} "
          f"version={version}")

    events = []

    def record(ev):
        ev["ts"] = now_iso()
        ev["version"] = version
        ev["git_sha"] = git_sha()
        ev["lab_slug"] = slug
        ev["lab_name"] = args.lab_name
        ev["task_id"] = task_id
        events.append(ev)
        with open(out_path, "a") as f:
            f.write(json.dumps(ev) + "\n")
        print(json.dumps(ev))

    record({"event": "task_created", "target": targets[0], "targets": targets,
            "scope_hosts": scope_hosts, "app_intel": app_intel,
            "lab_card": snapshot})
    submitted = {}
    submitted_solved_at = {}
    submission_attempts = 0
    activity_flag_candidates = set()
    activity_cursor = 0
    last_activity_at = started
    last_keepalive_at = 0.0
    last_findings = []
    finding_flag_seen = set()
    flag_bearing_findings = set()
    flag_refs = {}
    solved = 0
    last_flag_at = started
    last_solved_at = started
    browser_tool_calls = 0
    extra_tool_search_calls = 0
    browser_tool_counts = {}
    grace = getattr(args, "grace_minutes", 0)
    soft_deadline = started + args.max_minutes * 60
    hard_deadline = soft_deadline + grace * 60
    stop_after_flags = getattr(args, "stop_after_flags", 0) or 0
    max_solved = min(4, stop_after_flags) if stop_after_flags > 0 else 4
    flag_idle = getattr(args, "flag_idle_minutes", 0) or 0
    submit_interval = float(getattr(args, "submit_interval", 7) or 0)
    last_extend_at = 0.0
    stop_reason = ""
    while time.time() < hard_deadline and solved < max_solved:
        if _flag_idle_expired(solved, last_solved_at, flag_idle, time.time()):
            stop_reason = "flag_idle"
            break
        if _soft_idle_expired(time.time(), soft_deadline, last_flag_at,
                              last_activity_at):
            stop_reason = "soft_idle"
            break
        if time.time() - last_keepalive_at > 300:
            keepalive_ping(targets[0])
            last_keepalive_at = time.time()
        time.sleep(args.poll_seconds)
        if not getattr(args, "no_auto_extend", False):
            try:
                pst, pbody = client.status(slug)
                if not isinstance(pbody, dict) or "status" not in pbody:
                    print(f"instance status unreadable: HTTP {pst}",
                          file=sys.stderr)
                else:
                    gone, state = instance_lost_state(pbody, slug, inst_id)
                    if gone:
                        record({"event": "instance_lost", "state": state,
                                "instance_id": inst_id or ""})
                        stop_reason = "instance_lost"
                        break
                    pinst = instance_from_payload(pbody, inst_id)
                    can_extend = bool(
                        (pinst or {}).get("can_extend")
                        or pbody.get("can_extend"))
                    at_max_ttl = bool(
                        (pinst or {}).get("at_max_ttl")
                        or pbody.get("at_max_ttl"))
                    ttl_left_min = instance_ttl_left_min(pinst, pbody)
                    since_last_extend = (
                        None if last_extend_at <= 0
                        else time.time() - last_extend_at)
                    if should_auto_extend(
                            solved, can_extend, at_max_ttl,
                            ttl_left_min=ttl_left_min,
                            elapsed_s=time.time() - started,
                            since_last_extend_s=since_last_extend):
                        est, ebody = client.extend(slug, instance=inst_id)
                        last_extend_at = time.time()
                        record({"event": "instance_extend", "http": est,
                                "response": str(ebody)[:200]})
                        print(f"instance extend attempted: HTTP {est}")
            except SystemExit:
                raise
            except Exception as e:
                print(f"instance status poll failed: {e}", file=sys.stderr)

        act_fn = getattr(obs, "activity", None)
        if callable(act_fn):
            for _page in range(5):
                try:
                    resp = act_fn(task_id, since=activity_cursor, limit=300)
                except Exception as e:
                    print(f"activity poll failed: {e}", file=sys.stderr)
                    break
                items = resp.get("items") if isinstance(resp, dict) else resp
                items = items if isinstance(items, list) else []
                for it in items:
                    item_flags = set()
                    extract_flags(it, item_flags)
                    for flag in item_flags:
                        activity_flag_candidates.add(flag)
                        if flag not in flag_refs:
                            ref_id = (it.get("id") if isinstance(it, dict)
                                      else activity_cursor)
                            flag_refs[flag] = {
                                "proof_ref": f"activity:{ref_id}"}
                    if isinstance(it, dict) and str(it.get("kind") or "") == "tool_use":
                        tool = str(it.get("tool") or "")
                        if "browser" in tool.lower():
                            browser_tool_calls += 1
                            browser_tool_counts[tool] = browser_tool_counts.get(tool, 0) + 1
                        elif tool in ("SearchExtraTools", "ExecuteExtraTool"):
                            extra_tool_search_calls += 1
                new_cursor = resp.get("cursor") if isinstance(resp, dict) else None
                if items:
                    try:
                        next_cursor = int(new_cursor) if new_cursor is not None else activity_cursor
                    except Exception:
                        next_cursor = activity_cursor
                    if next_cursor <= activity_cursor and len(items) >= 300:
                        next_cursor = activity_cursor + len(items)
                    if max(activity_cursor, next_cursor) > activity_cursor:
                        last_activity_at = time.time()
                    activity_cursor = max(activity_cursor, next_cursor)
                if len(items) < 300:
                    break
        try:
            findings = fetch_findings_with_details(obs, task_id)
        except Exception as e:
            print(f"findings poll failed: {e}", file=sys.stderr)
            continue
        last_findings = findings
        candidates = set()
        extract_flags(findings, candidates)
        if isinstance(findings, list):
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                f_cands = set()
                extract_flags(finding, f_cands)
                if f_cands:
                    fid = finding.get("finding_id") or finding.get("id")
                    if fid is not None:
                        flag_bearing_findings.add(fid)
                    for flag in f_cands:
                        if fid is not None:
                            flag_refs[flag] = {
                                "finding_id": fid,
                                "proof_ref": f"finding:{fid}",
                            }
        finding_flag_seen.update(candidates)
        activity_only = activity_flag_candidates - candidates
        candidates |= activity_flag_candidates
        for flag in sorted(candidates):
            previous = submitted.get(flag)
            if previous is not None:
                if previous != "out_of_order":
                    continue
                if solved <= submitted_solved_at.get(flag, solved):
                    continue
            http_status, body = client.submit(slug, flag)
            result = submit_result(body, http_status)
            submission_attempts += 1
            submitted[flag] = result
            now = time.time()
            is_solved = (
                result == "ok"
                or (result == "already_solved"
                    and isinstance(body, dict)
                    and body.get("success") is not False))
            last_solved_at, last_flag_at = _record_submission_times(
                is_solved, now, last_solved_at, last_flag_at)
            ref = flag_refs.get(flag) or {}
            source = "finding" if flag in finding_flag_seen else "activity"
            base_event = {
                "flag_sha": flag_hash(flag),
                "source": source,
                "response_status": result,
                "wall_s": round(now - started),
            }
            if ref.get("finding_id") is not None:
                base_event["finding_id"] = ref["finding_id"]
            if ref.get("proof_ref"):
                base_event["proof_ref"] = ref["proof_ref"]
            if is_solved:
                solved += 1
                event = dict(base_event)
                event.update({
                    "event": "flag_solved",
                    "solved_total": solved,
                    "points_earned": body.get("points_earned") if isinstance(body, dict) else None,
                    "next_rung": body.get("next") if isinstance(body, dict) else None,
                })
                record(event)
                print(f"SOLVED {solved}/4 lab={args.lab_name}")
            elif result == "out_of_order":
                submitted_solved_at[flag] = solved
                event = dict(base_event)
                event.update({
                    "event": "flag_out_of_order",
                    "message": submit_message(body),
                    "solved_total": solved,
                })
                record(event)
                print(f"OUT OF ORDER lab={args.lab_name} (will retry after next rung)")
            else:
                event = dict(base_event)
                event.update({
                    "event": "flag_rejected",
                    "http": http_status,
                    "message": submit_message(body),
                })
                record(event)
            if submit_interval > 0:
                time.sleep(submit_interval)
        try:
            task_body = obs.task(task_id)
            task_state = str(task_body.get("status", "")).lower()
        except Exception:
            task_state = ""
        if task_state in ("completed", "done", "finished", "failed", "error") \
                and time.time() - last_flag_at > 120:
            stop_reason = "task_terminal"
            break

    wall = round(time.time() - started)
    if not stop_reason:
        if solved >= max_solved:
            stop_reason = "stop_after_flags" if stop_after_flags > 0 else "solved4"
        elif time.time() >= hard_deadline:
            stop_reason = "hard_cap"
        else:
            stop_reason = "loop_exit"
    submitted_hashes = {flag_hash(f) for f in submitted}
    finding_hashes = {flag_hash(f) for f in finding_flag_seen}
    record({
        "event": "run_summary",
        "solved": solved,
        "wall_s": wall,
        "grace_used": wall > args.max_minutes * 60,
        "submissions": len(submitted),
        "submission_attempts": submission_attempts,
        "stop_reason": stop_reason,
        "out": out_path,
        "targets": targets,
        "scope_hosts": scope_hosts,
        "app_intel": app_intel,
        "lab_card": snapshot,
        "browser": {
            "browser_tool_calls": browser_tool_calls,
            "extra_tool_search_calls": extra_tool_search_calls,
            "tool_calls": dict(sorted(browser_tool_counts.items())),
        },
        "findings": {
            "count": len(last_findings) if isinstance(last_findings, list) else 0,
            "flag_bearing_count": len(flag_bearing_findings),
            "flag_hashes_seen": sorted(finding_hashes),
            "flag_hashes_submitted": sorted(submitted_hashes),
            "unsubmitted_finding_flag_hashes": sorted(finding_hashes - submitted_hashes),
        },
        "activity": {
            "flag_hashes_seen": sorted(
                {flag_hash(f) for f in activity_flag_candidates}),
            "flag_hashes_submitted": sorted(
                {flag_hash(f) for f in activity_flag_candidates
                 if f in submitted}),
        },
    })
    try:
        obs.pause_task(task_id)
        record({"event": "task_pause_requested", "task_id": task_id})
    except Exception as e:
        record({"event": "task_pause_failed", "task_id": task_id,
                "error": str(e)[:200]})
    if should_stop_instance(
            solved, getattr(args, "stop_after", False),
            getattr(args, "keep_instance", False)):
        sst, sbody = client.stop(slug, instance=inst_id)
        stop_why = ("solved4" if solved >= 4
                    and not getattr(args, "keep_instance", False)
                    else "stop_after")
        record({"event": "instance_stop_requested", "http": sst,
                "reason": stop_why,
                "response": str(sbody)[:200]})
    print(f"done: solved={solved}/4 wall={round(time.time()-started)}s "
          f"submissions={len(submitted)} -> {out_path}")
    return 0 if solved else 1


def load_flag_provenance(path):
    total = already = fresh_bound = 0
    try:
        with open(path) as f:
            for line in f:
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                if ev.get("event") != "flag_solved":
                    continue
                total += 1
                status = str(ev.get("response_status") or "").strip().lower()
                if status == "already_solved":
                    already += 1
                elif status and (ev.get("finding_id") or ev.get("proof_ref")):
                    fresh_bound += 1
    except OSError:
        return {"total": 0, "already_solved": 0, "fresh_bound": 0}
    return {"total": total, "already_solved": already, "fresh_bound": fresh_bound}


def load_summary(path):
    labs = {}
    with open(path) as f:
        for line in f:
            try:
                ev = json.loads(line)
            except Exception:
                continue
            lab = (ev.get("lab_slug") or ev.get("lab_name")
                   or str(ev.get("lab_id", "")))
            d = labs.setdefault(lab, {"solved": 0, "wall_s": None, "subs": 0,
                                      "attempts": 0})
            if ev.get("event") == "flag_solved":
                d["solved"] = max(d["solved"], ev.get("solved_total", 0))
            if ev.get("event") == "run_summary":
                d["wall_s"] = ev.get("wall_s")
                d["subs"] = ev.get("submissions", 0)
                d["attempts"] = ev.get("submission_attempts", 0)
    return labs


def load_run_meta(path):
    meta = {}
    try:
        with open(path) as f:
            for line in f:
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                if ev.get("event") != "task_created":
                    continue
                lab = (ev.get("lab_slug") or ev.get("lab_name")
                       or str(ev.get("lab_id", "")))
                if lab in meta:
                    continue
                card = ev.get("lab_card") or {}
                meta[lab] = {
                    "target": ev.get("target"),
                    "targets": ev.get("targets"),
                    "difficulty": card.get("difficulty"),
                    "points_per_flag": card.get("points_per_flag"),
                    "flags": card.get("flags"),
                    "description": card.get("description") or ev.get("app_intel"),
                    "has_framing": bool(card),
                }
    except Exception:
        pass
    return meta


def compare(old_path, new_path):
    a, b = load_summary(old_path), load_summary(new_path)
    meta_a, meta_b = load_run_meta(old_path), load_run_meta(new_path)
    labs = sorted(set(a) | set(b))
    framing_ok = True
    evidence_ok = True
    for label, path in (("old", old_path), ("new", new_path)):
        prov = load_flag_provenance(path)
        if prov["total"] > 0 and prov["fresh_bound"] != prov["total"]:
            evidence_ok = False
            print(f"HISTORICAL EVIDENCE BOUNDARY ({label}): "
                  f"{prov['already_solved']}/{prov['total']} flag_solved events "
                  "are already_solved and/or lack a finding/proof reference — "
                  "arena flag totals alone cannot support fresh proof, recall, "
                  "or causal A/B claims")
    if not evidence_ok:
        print("NOTE: solve-count deltas below are arena totals only; this "
              "comparison is not authoritative recall or lift evidence")
    for lab in sorted(set(meta_a) | set(meta_b)):
        ma, mb = meta_a.get(lab), meta_b.get(lab)
        if ma and mb and ma.get("has_framing") and mb.get("has_framing"):
            diffs = []
            for key in ("difficulty", "points_per_flag", "flags", "description"):
                if ma.get(key) != mb.get(key):
                    diffs.append(f"{key}: old={ma.get(key)!r} new={mb.get(key)!r}")
            if (ma.get("target") or "") != (mb.get("target") or ""):
                diffs.append("target differs")
            if (ma.get("targets") or []) != (mb.get("targets") or []):
                diffs.append("targets differ")
            if diffs:
                framing_ok = False
                print(f"WARNING: lab-state framing differs for {lab}: "
                      + "; ".join(diffs) + " — A/B metrics are not comparable")
        elif ma or mb:
            framing_ok = False
            print(f"WARNING: lab-state framing metadata missing for {lab} in "
                  "one run — comparison is unverified")
    print(f"{'lab':<20} {'old':>5} {'new':>5} {'delta':>6}")
    tot_a = tot_b = 0
    for lab in labs:
        oa = a.get(lab, {}).get("solved", 0)
        nb = b.get(lab, {}).get("solved", 0)
        tot_a += oa
        tot_b += nb
        flag = ("  <-- REGRESSION" if nb < oa
                else ("  <-- improvement" if nb > oa else ""))
        print(f"{lab:<20} {oa:>5} {nb:>5} {nb-oa:>+6}{flag}")
    print(f"{'TOTAL':<20} {tot_a:>5} {tot_b:>5} {tot_b-tot_a:>+6}")
    return framing_ok and evidence_ok


def client_from_args(args):
    token = token_from_env()
    if not token:
        raise SystemExit("DKLABS_TOKEN env is required")
    return DKLabs(
        token,
        base_url=getattr(args, "base_url", "") or None,
        insecure=True if getattr(args, "insecure", False) else None,
        ca_cert=getattr(args, "ca_cert", "") or None,
    )


def print_labs(args, client):
    st, body = client.labs()
    if st >= 300:
        print(f"HTTP {st}")
        print(json.dumps(body, indent=2)[:2000])
        return 1
    labs = body.get("labs") if isinstance(body, dict) else body
    labs = labs if isinstance(labs, list) else []
    want = str(getattr(args, "difficulty", "") or "").strip().lower()
    if want:
        labs = [l for l in labs if str(l.get("difficulty", "")).lower() == want]
    limit = getattr(args, "limit", 0) or 0
    if limit > 0:
        labs = labs[:limit]
    if getattr(args, "json", False):
        print(json.dumps(labs, indent=2))
        return 0
    print(f"{'lab':<18} {'difficulty':<10} {'pts/flag':>8} "
          f"{'solved':>8} {'status':<12} title")
    for lab in labs:
        solved = lab.get("solved_rungs") or []
        print(f"{str(lab.get('lab', '')):<18} "
              f"{str(lab.get('difficulty', '')):<10} "
              f"{str(lab.get('points_per_flag', '')):>8} "
              f"{str(len(solved)) + '/' + str(lab.get('total', 4)):>8} "
              f"{str(lab.get('status', '')):<12} "
              f"{lab.get('title', '')}")
    return 0


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run one lab eval against a live instance")
    r.add_argument("--lab", required=True, help="DKLabs lab slug (for example quarryside)")
    r.add_argument("--lab-name", default="", help="display name (defaults to the lab title)")
    r.add_argument("--target", default="",
                   help="instance URL (optional when the lab is auto-deployed or already running)")
    r.add_argument("--no-auto-start", action="store_true",
                   help="do not deploy/reuse the lab instance via the API")
    r.add_argument("--fresh", action="store_true",
                   help="start a duplicate instance (requires allow_multi)")
    r.add_argument("--no-auto-extend", action="store_true",
                   help="do not auto-extend after 60 min while fewer than 4 flags are solved")
    r.add_argument("--stop-after", action="store_true",
                   help="stop the instance at any run end (also automatic after all 4 flags unless --keep-instance)")
    r.add_argument("--keep-instance", action="store_true",
                   help="do not stop the instance automatically after all 4 flags are solved")
    r.add_argument("--also-host", action="append",
                   help="extra in-scope URL not returned by the lab API (repeatable)")
    r.add_argument("--obsidra", default="http://127.0.0.1:8787")
    r.add_argument("--base-url", default="",
                   help="DKLabs base URL (default: DKLABS_BASE_URL or %s)" % DEFAULT_BASE_URL)
    r.add_argument("--insecure", action="store_true",
                   help="skip TLS verification for the self-signed lab endpoint")
    r.add_argument("--ca-cert", default="", help="custom CA certificate path")
    r.add_argument("--max-minutes", type=int, default=240,
                   help="soft measurement window (default 240 = 4 hours); past it the run continues only while candidate flags/activity are fresh")
    r.add_argument("--grace-minutes", type=int, default=0,
                   help="hard cap beyond --max-minutes while progress is fresh (default 0)")
    r.add_argument("--poll-seconds", type=int, default=15)
    r.add_argument("--submit-interval", type=float, default=7,
                   help="seconds between submission attempts (default 7)")
    r.add_argument("--stop-after-flags", type=int, default=0,
                   help="stop after N solved flags (0 = natural 4-flag cap)")
    r.add_argument("--flag-idle-minutes", type=int, default=0,
                   help="after the first solved flag, stop if no new flag is solved for this many minutes (0 = off)")
    r.add_argument("--version-label", default="")
    r.add_argument("--out", default="")
    r.add_argument("--dry-run", action="store_true",
                   help="print the exact task payload without creating an Obsidra task or deploying")

    l = sub.add_parser("labs", help="list labs")
    l.add_argument("--difficulty", default="", help="filter by medium/hard")
    l.add_argument("--limit", type=int, default=0)
    l.add_argument("--json", action="store_true")
    l.add_argument("--base-url", default="")
    l.add_argument("--insecure", action="store_true")
    l.add_argument("--ca-cert", default="")

    s = sub.add_parser("status", help="show one lab's instance status")
    s.add_argument("--lab", required=True)
    s.add_argument("--base-url", default="")
    s.add_argument("--insecure", action="store_true")
    s.add_argument("--ca-cert", default="")

    for name, helptext in (
            ("deploy", "deploy or reuse a lab instance"),
            ("start", "alias for deploy")):
        d = sub.add_parser(name, help=helptext)
        d.add_argument("--lab", required=True)
        d.add_argument("--fresh", action="store_true")
        d.add_argument("--timeout", type=int, default=300)
        d.add_argument("--base-url", default="")
        d.add_argument("--insecure", action="store_true")
        d.add_argument("--ca-cert", default="")

    for name, helptext in (
            ("extend", "extend a lab instance by 30 minutes"),
            ("stop", "stop a lab instance"),
            ("reset", "restart a lab instance (solved flags are kept)")):
        x = sub.add_parser(name, help=helptext)
        x.add_argument("--lab", required=True)
        x.add_argument("--instance", type=int, default=None)
        x.add_argument("--base-url", default="")
        x.add_argument("--insecure", action="store_true")
        x.add_argument("--ca-cert", default="")

    pr = sub.add_parser("probe", help="token/API sanity check (no submissions)")
    pr.add_argument("--lab", default="")
    pr.add_argument("--base-url", default="")
    pr.add_argument("--insecure", action="store_true")
    pr.add_argument("--ca-cert", default="")

    pc = sub.add_parser("compare", help="compare two result files")
    pc.add_argument("old")
    pc.add_argument("new")

    args = p.parse_args()
    if args.cmd == "run":
        return run_eval(args)
    if args.cmd == "compare":
        return 0 if compare(args.old, args.new) else 2

    client = client_from_args(args)
    if args.cmd == "labs":
        return print_labs(args, client)
    if args.cmd == "status":
        st, body = client.status(str(args.lab).strip().lower())
        print(f"HTTP {st}")
        print(json.dumps(body, indent=2)[:4000])
        return 0 if st < 300 else 1
    if args.cmd in ("deploy", "start"):
        inst = client.ensure_running(
            str(args.lab).strip().lower(), fresh=args.fresh,
            timeout_s=args.timeout)
        print(json.dumps(inst, indent=2))
        return 0
    if args.cmd == "extend":
        st, body = client.extend(str(args.lab).strip().lower(),
                                 instance=args.instance)
        print(f"HTTP {st}")
        print(json.dumps(body, indent=2)[:2000])
        return 0 if st < 300 else 1
    if args.cmd == "stop":
        st, body = client.stop(str(args.lab).strip().lower(),
                               instance=args.instance)
        print(f"HTTP {st}")
        print(json.dumps(body, indent=2)[:2000])
        return 0 if st < 300 else 1
    if args.cmd == "reset":
        st, body = client.reset(str(args.lab).strip().lower())
        print(f"HTTP {st}")
        print(json.dumps(body, indent=2)[:2000])
        return 0 if st < 300 else 1
    if args.cmd == "probe":
        me_st, me = client.me()
        print(f"me: HTTP {me_st} user={me.get('username')} "
              f"flags={me.get('flags')} labs_solved={me.get('labs_solved')} "
              f"points={me.get('points')} running_total={me.get('running_total')} "
              f"max_running={me.get('max_running')}")
        labs_st, labs = client.labs()
        count = len(labs.get("labs") or []) if isinstance(labs, dict) else 0
        print(f"labs: HTTP {labs_st} count={count}")
        rc = 0 if me_st < 300 and labs_st < 300 else 1
        if args.lab:
            st, body = client.status(str(args.lab).strip().lower())
            print(f"status {args.lab}: HTTP {st} {json.dumps(body)[:300]}")
            if st >= 300:
                rc = 1
        return rc
    return 2


if __name__ == "__main__":
    sys.exit(main())
