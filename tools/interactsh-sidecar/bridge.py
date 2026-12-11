#!/usr/bin/env python3
"""Bridge interactsh-client JSONL interactions into the Obsidra oob_hits table.

Validates the token against oob_tokens (expiry-aware), dedupes by hit CONTENT
(token, proto, method, host, path, remote, user-agent, headers — the
content-hash preimage), and persists a byte offset so restarts do not replay
old interactions. It never dedupes on received_at: two distinct hits in the
same second used to collapse into one.

Deployment names are env-configurable (IN-25):
  INTERACTSH_PG_CONTAINER (default obsidra-postgres-1)
  INTERACTSH_PG_USER      (default obsidra)
  INTERACTSH_PG_DB        (default obsidra)

All SQL is parameterized through psql variables (:'name' quoting applied by
psql itself); no value is string-interpolated into SQL text.
"""
import hashlib
import json
import os
import re
import subprocess
import time

JSONL = os.environ.get("INTERACTSH_JSONL", "/tmp/interactsh.jsonl")
OFFSET_FILE = os.environ.get("INTERACTSH_BRIDGE_OFFSET", "/tmp/interactsh_bridge.offset")
LOG_PATH = os.environ.get("INTERACTSH_BRIDGE_LOG", "/tmp/interactsh_bridge.log")
PG_CONTAINER = os.environ.get("INTERACTSH_PG_CONTAINER", "obsidra-postgres-1")
PG_USER = os.environ.get("INTERACTSH_PG_USER", "obsidra")
PG_DB = os.environ.get("INTERACTSH_PG_DB", "obsidra")
TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")

_log_fh = None


def log(msg):
    global _log_fh
    if _log_fh is None:
        _log_fh = open(LOG_PATH, "a", buffering=1)
    _log_fh.write(msg if msg.endswith("\n") else msg + "\n")


def psql(sql, variables=None):
    """Run one psql statement with :'name' variables bound via -v (IN-25)."""
    args = ["docker", "exec", "-i", PG_CONTAINER, "psql",
            "-U", PG_USER, "-d", PG_DB, "-At"]
    for key, value in (variables or {}).items():
        args += ["-v", f"{key}={value}"]
    args += ["-c", sql]
    p = subprocess.run(args, capture_output=True, text=True, timeout=20)
    return p.stdout.strip(), p.stderr.strip()


def hit_content_hash(token, proto, method, host, path, remote, ua, headers):
    """Stable content hash of one hit — its dedupe identity (IN-25)."""
    canonical = "\x1f".join([
        token, proto, method, host, path, remote, ua,
        json.dumps(headers, sort_keys=True),
    ])
    return hashlib.sha256(canonical.encode()).hexdigest()


def token_task(token):
    out, err = psql(
        "SELECT task_id FROM oob_tokens WHERE token=:'token' "
        "AND (expires_at IS NULL OR expires_at > now()) LIMIT 1",
        {"token": token},
    )
    if err:
        log(f"lookup error: {err}")
        return None
    try:
        return int(out)
    except ValueError:
        return None


def insert_hit(token, task_id, proto, method, host, path, remote, ua, headers, ts):
    headers_json = json.dumps(headers)
    digest = hit_content_hash(token, proto, method, host, path, remote, ua, headers)
    # Dedupe on content (the hash preimage columns), NOT received_at: the old
    # (token, proto, received_at) key dropped distinct hits landing in the
    # same second. task_id is int-validated by token_task and bound as a
    # numeric psql variable.
    sql = (
        "INSERT INTO oob_hits(token,task_id,proto,method,host,path,remote_addr,user_agent,headers,body,received_at) "
        "SELECT :'token', :task_id, :'proto', :'method', :'host', :'path', :'remote', :'ua', :'headers_json'::jsonb, '', :'ts'::timestamptz "
        "WHERE NOT EXISTS (SELECT 1 FROM oob_hits WHERE token=:'token' AND proto=:'proto' "
        "AND method=:'method' AND host=:'host' AND path=:'path' AND remote_addr=:'remote' "
        "AND user_agent=:'ua' AND headers=:'headers_json'::jsonb)"
    )
    _, err = psql(sql, {
        "token": token, "task_id": int(task_id), "proto": proto,
        "method": method, "host": host, "path": path, "remote": remote,
        "ua": ua, "headers_json": headers_json, "ts": ts,
    })
    if err:
        log(f"insert error: {err}")
    else:
        log(f"hit bridged: {proto} {host}{path} token={token[:8]}… task={task_id} content={digest[:12]}")


def handle(d):
    proto = d.get("protocol", "")
    ts = d.get("timestamp", "")
    token = None
    if proto == "http":
        req = (d.get("raw-request") or "").replace("\r\n", "\n")
        lines = req.split("\n")
        parts = lines[0].split(" ") if lines else []
        path = parts[1] if len(parts) > 1 else "/"
        m = re.search(r"/oob/([0-9a-f]{32})", path)
        if m:
            token = m.group(1)
        host = next((l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("host:")), "")
        ua = next((l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("user-agent:")), "")
        method = parts[0] if parts else "GET"
        headers = {"Host": host, "User-Agent": ua}
        host_path = host + path
    elif proto == "dns":
        full_id = (d.get("full-id") or "").strip()
        first = full_id.split(".")[0]
        if TOKEN_RE.match(first):
            token = first
        host = full_id
        ua, method = "", ""
        host_path = full_id
        headers = {"q-type": d.get("q-type", "")}
    else:
        return
    if not token:
        return
    task_id = token_task(token)
    if task_id is None:
        log(f"ignored interaction for unknown/expired token {token[:8]}…")
        return
    insert_hit(token, task_id, proto, method, host, host_path, d.get("remote-address", ""), ua, headers, ts)


def load_offset():
    try:
        with open(OFFSET_FILE, "r", encoding="utf-8") as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return 0


def save_offset(value):
    tmp = OFFSET_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(str(value))
    os.replace(tmp, OFFSET_FILE)


def main():
    offset = load_offset()
    log(f"bridge started at offset {offset}")
    while True:
        try:
            if os.path.exists(JSONL):
                size = os.path.getsize(JSONL)
                if size < offset:
                    offset = 0
                if size > offset:
                    with open(JSONL, "r", encoding="utf-8", errors="replace") as fh:
                        fh.seek(offset)
                        for line in fh:
                            try:
                                handle(json.loads(line))
                            except Exception as exc:  # noqa: BLE001 - keep the bridge alive
                                log(f"parse error: {exc}")
                        offset = fh.tell()
                    save_offset(offset)
        except Exception as exc:  # noqa: BLE001 - keep the bridge alive
            log(f"loop error: {exc}")
        time.sleep(1)


if __name__ == "__main__":
    main()
