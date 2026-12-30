#!/usr/bin/env python3
"""Host-side unified Cloud Fleet & Local Android/iOS Device Provisioner for Obsidra.

The Obsidra server runs in a container and reaches the host's adb server through
ADB_SERVER_SOCKET=tcp:host.docker.internal:5037 and this provisioner on :8799.
This agent runs on the host next to the Android SDK (and OpenSSH / Xcode simctl)
and handles:
  - Starting adb with `-a` so containers can reach tcp:host.docker.internal:5037
  - Syncing the full VSPhone cloud fleet (userEquipment/list + utils/padInfo)
  - Zero-copy-paste auto-fetch & auto-refresh of rotating 24h SSH->ADB credentials
    (userEquipment/padAdb with {"padCode": ..., "enabled": true})
  - Self-healing SSH-to-ADB tunnels using SSH_ASKPASS (zero secret leakage in argv/logs),
    loopback-only forwarding, conflict-free local ports, keepalives, and auto-reconnect
  - Capability-aware fleet selection (android_version, region, pad_code, task leases)
  - Cloud-native proxy wiring: `adb reverse tcp:8788 tcp:<relay port>` + `http_proxy=127.0.0.1:8788`
    (a ProxyRelay on 9088 in this container forwards to the host recorder published at 172.17.0.1:9088)
  - Non-destructive cloud release hygiene (reset proxy, clear reverse/forward, stop frida-server,
    optional pm clear, disconnect adb, close SSH tunnel without touching remote VM)
  - Opt-in local Android AVD / iOS Simulator fallback when prefer="local"
"""
import argparse
import atexit
import datetime
import hashlib
import hmac
import json
import os
import re
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
_SERIAL_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,128}$")
_REMOTE_RE = re.compile(r"^([A-Za-z0-9._-]+):(\d{1,5})$")
_VSPHONE_API_BASE = "https://api.vsphone.com/vsphone/api"
# A pad whose VSPhone padAdb permission check keeps failing (e.g. code=1210
# "Permission verification failed") will not heal by being retried on every
# lease: live evidence showed the same dead pad retried 40 times. After
# PAD_ADB_FAILURE_THRESHOLD consecutive padAdb failures the pad is skipped
# for PAD_ADB_COOLDOWN_SECONDS; a successful connect clears the strikes.
PAD_ADB_FAILURE_THRESHOLD = 3
PAD_ADB_COOLDOWN_SECONDS = 600
# IN-1: the agent installs APKs and mints VSPhone/rtc tokens, so it must never
# start unauthenticated. A token shorter than this is refused at startup.
MIN_TOKEN_LEN = 32
# The adb server endpoint this agent uses (the one that owns the cloud-device SSH
# tunnels and local emulators). Clients (Obsidra's adb commands, the mobile MCP
# server) are told this in /health and /ensure so they talk to the SAME adb
# server; the container-wide ADB_SERVER_SOCKET is only a deployment default and
# may point at a different adb server when the agent's adb port is published
# elsewhere (e.g. the host's own adb already owns :5037).
DEFAULT_ADB_SERVER_SOCKET = "tcp:host.docker.internal:5037"


def normalize_adb_server_socket(raw):
    """Return a canonical ``tcp:host:port`` adb server socket, or the default."""
    s = str(raw or "").strip()
    if not s:
        return DEFAULT_ADB_SERVER_SOCKET
    if not s.startswith("tcp:"):
        s = "tcp:" + s
    return s
MOBILE_PROXY_DEVICE_PORT = 8788
DEFAULT_PROXY_REVERSE_PORT = 9088
PROXY_REVERSE_PORT_ENV = "OBSIDRA_MOBILE_PROXY_HOST_PORT"
PROXY_RELAY_PORT_ENV = "OBSIDRA_MOBILE_PROXY_RELAY_PORT"
PROXY_UPSTREAM_ENV = "OBSIDRA_MOBILE_PROXY_UPSTREAM"
# Per-app VPN capture companion (BAIZ-TCP/EVENT) reverse target: device
# 127.0.0.1:9090 -> this container's relay -> host-published Obsidra VPN relay.
DEFAULT_VPN_RELAY_PORT = 9090
VPN_RELAY_PORT_ENV = "OBSIDRA_MOBILE_VPN_RELAY_PORT"
VPN_HOST_PORT_ENV = "OBSIDRA_MOBILE_VPN_HOST_PORT"
VPN_UPSTREAM_ENV = "OBSIDRA_MOBILE_VPN_UPSTREAM"


def _token_allowed(provided, expected):
    """Constant-time token check; fail closed when no token is configured."""
    if not expected:
        return False
    return hmac.compare_digest(provided or "", expected)


_PAD_ADB_FAILURE_MARKERS = ("padadb", "vs api adb")
_VS_AUTH_FAILURE_MARKERS = (
    "login expired",
    "code=2017",
    "code=401",
    "code=403",
    "token expired",
    "token invalid",
    "please log in again",
    "not logged in",
    "unauthorized",
    "authentication failed",
    "invalid signature",
    "signature mismatch",
    "no vsphone auth configured",
    "no web token",
    "web token: not configured",
    "not configured for auto-refresh",
    "neither vs cli",
)
VS_PAD_ADB_TTL_MINUTES = 10080
VS_ONLINE_ADB_SETTLE_SECONDS = 2.0

# /health is polled by mobile_doctor with a 6s HTTP timeout and by the UI with
# ~10s; keep a hung adb probe + bounded recovery + one retry under that. The
# full supervisor-wait path (12 x 0.25s, up to 30s start-server) is reserved for
# ensure(), which has no such tight caller deadline.
HEALTH_ADB_PROBE_TIMEOUT = 1.5
HEALTH_ADB_RETRY_TIMEOUT = 1.5
HEALTH_ADB_RESTART_WAIT_ATTEMPTS = 2
HEALTH_ADB_RESTART_CMD_TIMEOUT = 0.8
HEALTH_ADB_RESTART_VERIFY_TIMEOUT = 0.6


def find_tool(name, env_var=None, optional=False):
    base = (os.environ.get(env_var) if env_var else None) or os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not base and sys.platform == "darwin":
        mac_sdk = os.path.expanduser("~/Library/Android/sdk")
        if os.path.isdir(mac_sdk):
            base = mac_sdk
    if base:
        for cand in (
            os.path.join(base, "platform-tools", name),
            os.path.join(base, "emulator", name),
            os.path.join(base, name),
        ):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    found = shutil.which(name)
    if found:
        return found
    if optional:
        return ""
    raise SystemExit("device-agent: cannot find %s (set ANDROID_HOME)" % name)


def parse_ssh_command(raw_cmd):
    """Extract validated (ssh_user, ssh_host, ssh_port, local_port, remote_target) from a VSPhone/SSH tunnel command."""
    if not raw_cmd or not isinstance(raw_cmd, str):
        raise ValueError("ssh_command must be a non-empty string")
    try:
        tokens = shlex.split(raw_cmd.strip())
    except ValueError as exc:
        raise ValueError("invalid ssh_command quoting: %s" % exc)
    ssh_user = ""
    ssh_host = ""
    ssh_port = 22
    local_port = 0
    remote_target = "localhost:1"

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "ssh":
            i += 1
            continue
        if tok == "-p" and i + 1 < len(tokens):
            ssh_port = int(tokens[i + 1])
            i += 2
            continue
        if tok.startswith("-p") and len(tok) > 2 and tok[2:].isdigit():
            ssh_port = int(tok[2:])
            i += 1
            continue
        if tok == "-L" and i + 1 < len(tokens):
            spec = tokens[i + 1]
            local_port, remote_target = _parse_l_forward(spec)
            i += 2
            continue
        if tok.startswith("-L") and len(tok) > 2:
            local_port, remote_target = _parse_l_forward(tok[2:])
            i += 1
            continue
        if tok in ("-o", "-i", "-l", "-F", "-J", "-W") and i + 1 < len(tokens):
            if tok == "-l":
                ssh_user = tokens[i + 1]
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if "@" in tok and not ssh_host:
            u, h = tok.split("@", 1)
            ssh_user = u
            ssh_host = h
        elif tok == "adb":
            break
        i += 1

    return validate_cloud_tunnel_params(ssh_user, ssh_host, ssh_port, local_port, remote_target)


def _parse_l_forward(spec):
    parts = spec.split(":")
    if len(parts) == 3:
        lport_s, rhost, rport_s = parts
    elif len(parts) == 4:
        _, lport_s, rhost, rport_s = parts
    else:
        raise ValueError("unsupported -L forward spec %r" % (spec,))
    lport = int(lport_s)
    rport = int(rport_s)
    if not (1 <= rport <= 65535):
        raise ValueError("invalid remote forward port %d" % rport)
    return lport, "%s:%d" % (rhost, rport)


def validate_cloud_tunnel_params(ssh_user, ssh_host, ssh_port, local_port, remote_target):
    ssh_user = (ssh_user or "s").strip()
    ssh_host = (ssh_host or "").strip()
    remote_target = (remote_target or "localhost:1").strip()
    try:
        ssh_port = int(ssh_port or 22)
        local_port = int(local_port or 0)
    except (TypeError, ValueError):
        raise ValueError("ssh_port and local_port must be integers")
    if not _USER_RE.match(ssh_user):
        raise ValueError("invalid ssh_user %r" % (ssh_user,))
    if not _HOST_RE.match(ssh_host):
        raise ValueError("invalid ssh_host %r" % (ssh_host,))
    if not (1 <= ssh_port <= 65535):
        raise ValueError("ssh_port out of range: %d" % ssh_port)
    if not (1024 <= local_port <= 65535):
        raise ValueError("local_port must be in 1024..65535, got %d" % local_port)
    m = _REMOTE_RE.match(remote_target)
    if not m or not (1 <= int(m.group(2)) <= 65535):
        raise ValueError("invalid remote_target %r" % (remote_target,))
    return {
        "ssh_user": ssh_user,
        "ssh_host": ssh_host,
        "ssh_port": ssh_port,
        "local_port": local_port,
        "remote_target": remote_target,
    }


def parse_proxy_port(proxy_val, explicit_port=None):
    if explicit_port is not None:
        try:
            p = int(explicit_port)
            if 1 <= p <= 65535:
                return p
        except (TypeError, ValueError):
            pass
    s = (proxy_val or "").strip()
    if not s or s == ":0":
        return 0
    if ":" in s:
        try:
            p = int(s.rsplit(":", 1)[1])
            if 1 <= p <= 65535:
                return p
        except ValueError:
            return 0
    return 0


def parse_proxy_reverse_port(explicit_port=None):
    """Host port that `adb reverse tcp:8788 tcp:<port>` forwards to.

    The Obsidra recorder listens on 8788 inside its container; docker-compose
    publishes it as 127.0.0.1:9088 on the host. Reversing to 8788 therefore
    targets a port where nothing is listening (task-84 capture failure). Prefer
    the server-supplied value, then env, then the compose default 9088.
    """
    for raw in (explicit_port, os.environ.get(PROXY_REVERSE_PORT_ENV)):
        if raw is None or str(raw).strip() == "":
            continue
        try:
            p = int(raw)
            if 1 <= p <= 65535:
                return p
        except (TypeError, ValueError):
            continue
    return DEFAULT_PROXY_REVERSE_PORT


def _local_gateway_ip():
    """Best-effort default-route gateway of this container (host bridge IP)."""
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as f:
            next(f, None)
            for line in f:
                parts = line.split()
                if len(parts) >= 3 and parts[1] == "00000000":
                    gw = int(parts[2], 16)
                    if gw:
                        return ".".join(str((gw >> (8 * i)) & 0xFF) for i in range(4))
    except (OSError, ValueError):
        pass
    return ""


def proxy_relay_config():
    """Resolve the in-container relay (adb reverse target) -> host recorder.

    The adb server lives inside the obsidra-device-agent container, so
    `adb reverse tcp:8788 tcp:<port>` targets 127.0.0.1:<port> in THIS
    container, not the Docker host. A small relay on 9088 forwards to the
    recorder published on the host docker bridge (default gateway:9088).
    """
    listen_port = parse_proxy_reverse_port(None)
    raw_port = os.environ.get(PROXY_RELAY_PORT_ENV)
    if raw_port:
        try:
            p = int(raw_port)
            if 1 <= p <= 65535:
                listen_port = p
        except (TypeError, ValueError):
            pass
    host_port = DEFAULT_PROXY_REVERSE_PORT
    raw_host_port = os.environ.get(PROXY_REVERSE_PORT_ENV)
    if raw_host_port:
        try:
            p = int(raw_host_port)
            if 1 <= p <= 65535:
                host_port = p
        except (TypeError, ValueError):
            pass
    upstream = (os.environ.get(PROXY_UPSTREAM_ENV) or "").strip()
    if upstream:
        if ":" in upstream:
            host, _, port = upstream.rpartition(":")
            try:
                pp = int(port)
                if host and 1 <= pp <= 65535:
                    return ("127.0.0.1", listen_port, host, pp)
            except ValueError:
                pass
    return ("127.0.0.1", listen_port, _local_gateway_ip() or "172.17.0.1", host_port)


def vpn_relay_config():
    """Resolve the per-app VPN companion relay target -> host VPN relay.

    The companion connects to 127.0.0.1:9090 on the device; `adb reverse
    tcp:9090 tcp:9090` lands in THIS container (where the adb server runs), so
    a relay here forwards to the Obsidra VPN relay published on the host docker
    bridge (default gateway:9090). Env overrides mirror the proxy relay so
    non-default deployments can align server and agent ports.
    """
    listen_port = DEFAULT_VPN_RELAY_PORT
    raw = (os.environ.get(VPN_RELAY_PORT_ENV) or "").strip()
    if raw:
        try:
            p = int(raw)
            if 1 <= p <= 65535:
                listen_port = p
        except ValueError:
            pass
    host_port = DEFAULT_VPN_RELAY_PORT
    raw_host = (os.environ.get(VPN_HOST_PORT_ENV) or "").strip()
    if raw_host:
        try:
            p = int(raw_host)
            if 1 <= p <= 65535:
                host_port = p
        except ValueError:
            pass
    upstream = (os.environ.get(VPN_UPSTREAM_ENV) or "").strip()
    if upstream and ":" in upstream:
        host, _, port = upstream.rpartition(":")
        try:
            pp = int(port)
            if host and 1 <= pp <= 65535:
                return ("127.0.0.1", listen_port, host, pp)
        except ValueError:
            pass
    return ("127.0.0.1", listen_port, _local_gateway_ip() or "172.17.0.1", host_port)


class ProxyRelay:
    """Tiny TCP relay: adb reverse target -> host-published recorder.

    adb reverse can only target a port on the adb server's own host (here the
    device-agent container). Relaying to the host gateway makes the auto-wired
    proxy reach the Obsidra recorder without changing the adb server topology.
    """

    def __init__(self, listen_host, listen_port, upstream_host, upstream_port, logger=None):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.log = logger or (lambda m: None)
        self._sock = None
        self._stop = threading.Event()
        self._thread = None
        self.running = False

    def start(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.listen_host, self.listen_port))
            s.listen(64)
            s.settimeout(1.0)
            self._sock = s
            self.listen_port = s.getsockname()[1]
            self._stop.clear()
            self._thread = threading.Thread(target=self._serve, name="proxy-relay", daemon=True)
            self._thread.start()
            self.running = True
            self.log("proxy relay %s:%d -> %s:%d" % (
                self.listen_host, self.listen_port, self.upstream_host, self.upstream_port))
            return True
        except Exception as exc:
            self.log("proxy relay start failed: %s" % exc)
            self.running = False
            return False

    def _serve(self):
        while not self._stop.is_set() and self._sock is not None:
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client):
        upstream = None
        try:
            upstream = socket.create_connection((self.upstream_host, self.upstream_port), timeout=5)
            client.settimeout(None)
            upstream.settimeout(None)
            while not self._stop.is_set():
                r, _, _ = select.select([client, upstream], [], [], 1.0)
                if not r:
                    continue
                for src in r:
                    data = src.recv(65536)
                    if not data:
                        return
                    (upstream if src is client else client).sendall(data)
        except OSError:
            pass
        finally:
            for s in (client, upstream):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass

    def stop(self):
        self._stop.set()
        self.running = False
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def status(self):
        return {
            "running": self.running,
            "listen": "%s:%d" % (self.listen_host, self.listen_port),
            "upstream": "%s:%d" % (self.upstream_host, self.upstream_port),
        }


def parse_expire_epoch(expire_str):
    """Parse VSPhone expireTime like '2026-12-04 15:58:32' (UTC+8) to unix epoch seconds, or 0."""
    s = (expire_str or "").strip()
    if not s:
        return 0.0
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            dt = datetime.datetime.strptime(s[:19], fmt)
            # VSPhone backend timestamps are UTC+8 (Asia/Shanghai)
            tz = datetime.timezone(datetime.timedelta(hours=8))
            return dt.replace(tzinfo=tz).timestamp()
        except ValueError:
            continue
    return 0.0


def match_region(dev, want_region):
    want = (want_region or "").strip().lower()
    if not want:
        return True
    meta = dev.get("meta") or {}
    hay = " ".join(str(x or "") for x in (
        dev.get("region"), dev.get("country_code"),
        meta.get("region"), meta.get("country_code"), meta.get("sim_country"),
    )).lower()
    aliases = {
        "hk": ("hk", "hong kong"),
        "hong kong": ("hk", "hong kong"),
        "vn": ("vn", "vietnam"),
        "vietnam": ("vn", "vietnam"),
        "kr": ("kr", "south korea", "korea"),
        "south korea": ("kr", "south korea", "korea"),
        "uk": ("gb", "uk", "united kingdom"),
        "gb": ("gb", "uk", "united kingdom"),
        "united kingdom": ("gb", "uk", "united kingdom"),
        "th": ("th", "thailand"),
        "thailand": ("th", "thailand"),
        "sg": ("sg", "singapore"),
        "us": ("us", "united states"),
    }
    tokens = aliases.get(want, (want,))
    return any(tok in hay for tok in tokens)


def _parse_ver_tuple(raw):
    s = (raw or "").strip().lower().replace("android", "").strip()
    m = re.match(r"^(\d+)(?:\.(\d+))?$", s)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2) or 0))


def match_android_version(dev, want_ver):
    want = (want_ver or "").strip().lower().replace("android", "").strip()
    if not want:
        return True
    meta = dev.get("meta") or {}
    have_raw = str(dev.get("android_version") or meta.get("android_version") or "").strip().lower().replace("android", "").strip()
    have = _parse_ver_tuple(have_raw)
    if have is None:
        return False

    # Range syntax: "12-15" (inclusive)
    rm = re.match(r"^(\d+(?:\.\d+)?)\s*-\s*(\d+(?:\.\d+)?)$", want)
    if rm:
        lo = _parse_ver_tuple(rm.group(1))
        hi = _parse_ver_tuple(rm.group(2))
        return lo is not None and hi is not None and lo <= have <= hi

    # Suffix syntax: "13+"
    if want.endswith("+"):
        lo = _parse_ver_tuple(want[:-1])
        return lo is not None and have >= lo

    # Comparator syntax: ">=12", "<=15", ">11", "<16", "=12"
    cm = re.match(r"^(>=|<=|>|<|=)\s*(\d+(?:\.\d+)?)$", want)
    if cm:
        op, rhs_s = cm.group(1), cm.group(2)
        rhs = _parse_ver_tuple(rhs_s)
        if rhs is None:
            return False
        if op == ">=":
            return have >= rhs
        if op == "<=":
            return have <= rhs
        if op == ">":
            return have > rhs
        if op == "<":
            return have < rhs
        return have == rhs

    # Exact major or major.minor match: "12" matches "12" or "12.1"
    exact = _parse_ver_tuple(want)
    if exact is None:
        return False
    if "." not in want:
        return have[0] == exact[0]
    return have == exact


_SMS_KV_RE = re.compile(r"(?:^|,\s*|\s)(address|body|date|type)=")


def parse_sms_content_query(text, limit=20):
    """Parse `content query --projection address:body:date:type` output.

    Rows look like ``Row: 0 address=+1…, body=…, date=…, type=1``. Body is
    free text (it may contain commas), so each value runs until the next
    known key boundary instead of splitting the row on commas.
    """
    try:
        limit = int(limit or 20)
    except (TypeError, ValueError):
        limit = 20
    if limit < 1:
        limit = 20
    if limit > 50:
        limit = 50
    messages = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("Row:"):
            continue
        spans = [(m.group(1), m.end(), m.start()) for m in _SMS_KV_RE.finditer(line)]
        fields = {}
        for i, (key, val_start, _seg_start) in enumerate(spans):
            end = spans[i + 1][2] if i + 1 < len(spans) else len(line)
            fields[key] = line[val_start:end].strip().rstrip(",").strip()
        messages.append({
            "address": fields.get("address", ""),
            "body": fields.get("body", ""),
            "date": fields.get("date", ""),
            "type": fields.get("type", ""),
        })
        if len(messages) >= limit:
            break
    return messages


def _is_adb_transport_error(exc):
    s = str(exc or "").lower()
    for pat in ("not found", "device offline", "closed", "broken pipe", "protocol fault", "cannot connect", "unauthorized", "no devices"):
        if pat in s:
            return True
    return False


class Provisioner:
    def __init__(self, data_root, avd, boot_timeout, logger, start_adb=True, adb_advertise=None):
        self.data_root = os.path.abspath(data_root)
        self.avd = avd
        self.boot_timeout = boot_timeout
        # Advertised to clients in /health and /ensure: the adb server endpoint
        # that owns the device serials this agent hands out.
        self.adb_advertise = normalize_adb_server_socket(
            adb_advertise if adb_advertise is not None else os.environ.get("OBSIDRA_ADB_ADVERTISE"))
        self.adb = find_tool("adb", "ANDROID_HOME")
        self.emulator = find_tool("emulator", "ANDROID_HOME", optional=True)
        self.ssh = find_tool("ssh", optional=True)
        self.xcrun = find_tool("xcrun", "XCODE_HOME", optional=True)
        self.vs_cli = self._find_vs_cli()
        self.proxy_relay = None
        self.vpn_relay = None
        self.log = logger
        # Lock hierarchy (strict, deadlock-free):
        #   1. Per-device lock (self._device_lock(key)) is ALWAYS acquired OUTER, held across slow SSH/ADB/install I/O.
        #   2. self.lock is ALWAYS a short INNER state lock (dict reads/writes + atomic JSON saves ONLY).
        #   NEVER acquire a device lock while holding self.lock.
        self.lock = threading.RLock()
        self._dev_locks = {}

        self.cloud_state_path = os.path.join(self.data_root, "cloud_devices.json")
        self.leases_state_path = os.path.join(self.data_root, "leases.json")
        self.vsphone_acct_path = os.path.join(self.data_root, "vsphone_account.json")
        self.known_hosts_path = os.path.join(self.data_root, "cloud_known_hosts")
        self.askpass_path = os.path.join(self.data_root, ".obsidra-ssh-askpass")
        self.cloud_devices = {}   # id -> dict (contains ssh_key internally; never returned over HTTP)
        self.vsphone_account = {} # {"token","user_id", optional "access_key","secret_key"} (0600 on disk; never returned)
        self.cloud_procs = {}     # id -> subprocess.Popen
        self.leases = {}          # serial -> {"task_id", "leased_at", "lease_seconds", "device_id", ...}
        self.pending_leases = {}  # dev_id -> task_id (in-flight reservation while connecting/installing)
        self.pad_adb_failures = {}  # dev_id -> consecutive padAdb failure count
        self.pad_cooldown_until = {}  # dev_id -> epoch time until which the pad is skipped
        self.vsphone_auth_error = ""  # last global VSPhone auth/config failure (sanitized)
        # A lease must not outlive the run that took it: without a TTL a crashed/cancelled
        # task wedges a paid cloud device (and its SSH tunnel) until the agent restarts, and
        # starves every later task. Live evidence: two of 19 pads stayed leased to dead tasks.
        self.lease_ttl = int(os.environ.get("OBSIDRA_MOBILE_LEASE_TTL", "7200"))

        self._ensure_askpass_helper()
        self._load_cloud_devices()
        self._load_vsphone_account()
        self._load_leases()
        if start_adb:
            self._reap_orphaned_tunnels()
            self._ensure_adb_all_interfaces()

    def _device_lock(self, key):
        with self.lock:
            lk = self._dev_locks.get(key)
            if lk is None:
                lk = threading.Lock()
                self._dev_locks[key] = lk
            return lk

    def _load_leases(self):
        if not os.path.isfile(self.leases_state_path):
            return
        try:
            with open(self.leases_state_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                return
            now = time.time()
            kept = {}
            for serial, lease in data.items():
                if not isinstance(lease, dict):
                    continue
                ttl = int(lease.get("lease_seconds") or self.lease_ttl)
                if ttl > 0 and now - float(lease.get("leased_at") or 0) >= ttl:
                    continue
                kept[serial] = lease
            self.leases = kept
            if len(kept) != len(data):
                self._save_leases()
        except Exception as exc:
            self.log("warning: failed reading %s: %s" % (self.leases_state_path, exc))

    def _save_leases(self):
        os.makedirs(self.data_root, exist_ok=True)
        tmp = self.leases_state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.leases, f, indent=2, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.leases_state_path)

    def _reap_orphaned_tunnels(self):
        """Terminate any stale ssh processes left behind by a prior crashed/restarted device-agent."""
        marker = "UserKnownHostsFile=%s" % self.known_hosts_path
        try:
            out = subprocess.run(["ps", "-eo", "pid,comm,args"], capture_output=True, text=True, timeout=10).stdout
            for line in out.splitlines()[1:]:
                parts = line.strip().split(None, 2)
                if len(parts) < 3:
                    continue
                pid_s, comm, args = parts
                if os.path.basename(comm) != "ssh" or marker not in args:
                    continue
                try:
                    os.kill(int(pid_s), signal.SIGTERM)
                except Exception:
                    pass
        except Exception:
            pass

    def shutdown_all_tunnels(self):
        """Cleanly terminate all managed SSH tunnel child processes on agent exit."""
        with self.lock:
            for dev_id in list(self.cloud_procs.keys()):
                self._stop_tunnel_locked(dev_id)

    def _ensure_askpass_helper(self):
        os.makedirs(self.data_root, exist_ok=True)
        script = "#!/bin/sh\nprintf '%s\\n' \"$OBSIDRA_SSH_KEY\"\n"
        tmp = self.askpass_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(script)
        os.chmod(tmp, 0o700)
        os.replace(tmp, self.askpass_path)

    def _load_cloud_devices(self):
        if not os.path.isfile(self.cloud_state_path):
            return
        try:
            with open(self.cloud_state_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                self.cloud_devices = data
        except Exception as exc:
            self.log("warning: failed reading %s: %s" % (self.cloud_state_path, exc))

    def _save_cloud_devices(self):
        os.makedirs(self.data_root, exist_ok=True)
        tmp = self.cloud_state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.cloud_devices, f, indent=2, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.cloud_state_path)

    def _load_vsphone_account(self):
        if not os.path.isfile(self.vsphone_acct_path):
            return
        try:
            # AK/SK may be provisioned directly into this file. Enforce the
            # documented 0600 mode on load instead of trusting the creator's
            # umask/editor; _save_vsphone_account only chmods when it writes.
            try:
                st = os.stat(self.vsphone_acct_path)
                if st.st_mode & 0o077:
                    os.chmod(self.vsphone_acct_path, 0o600)
                    self.log("tightened vsphone account state permissions to 0600")
            except OSError as exc:
                self.log("warning: %s is readable by group/others and chmod 0600 failed: %s"
                         % (self.vsphone_acct_path, exc))
            with open(self.vsphone_acct_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                self.vsphone_account = data
        except Exception as exc:
            self.log("warning: failed reading %s: %s" % (self.vsphone_acct_path, exc))

    def _save_vsphone_account(self):
        os.makedirs(self.data_root, exist_ok=True)
        tmp = self.vsphone_acct_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.vsphone_account, f, indent=2, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.vsphone_acct_path)

    def _ensure_adb_all_interfaces(self):
        if self._adb_listening_all_interfaces():
            return
        self._restart_adb()

    def _kill_adb_processes(self):
        """Force-kill wedged adb clients/server so a fresh daemon can bind :5037."""
        try:
            entries = os.listdir("/proc")
        except OSError:
            return  # non-Linux host (macOS) has no procfs; start-server fallback handles it
        for entry in entries:
            if not entry.isdigit():
                continue
            try:
                with open("/proc/%s/comm" % entry, "r", encoding="utf-8") as f:
                    comm = f.read().strip()
                if comm == "adb":
                    os.kill(int(entry), signal.SIGKILL)
            except Exception:
                pass

    def _restart_adb(self, wait_attempts=12, command_timeout=30, verify_timeout=2.0):
        """Replace a stuck/loopback-only adb server, preferring the supervisor loop.

        The container entrypoint runs `adb -a -P 5037 server nodaemon` in a
        restart loop. Killing adb processes lets that loop rebind wildcard;
        spawning our own `start-server` immediately would fight it for :5037
        and left 127 stuck adb processes on 2026-12-15. Wait for the
        supervisor first and only fall back to starting a daemon when absent.

        On hosts without a readable procfs (macOS/Windows) or when the listener
        state is unknown, _kill_adb_processes cannot find the daemon and the
        wildcard probe always reports unknown=healthy. Use the adb client's
        kill-server then start-server there, and verify the server again.

        Returns True when the restarted server answers `adb devices`.
        """
        self._kill_adb_processes()
        state = self._adb_listening_state()
        if state == "unknown":
            self.log("adb proc table unavailable; forcing kill-server/start-server recovery")
            try:
                self._run([self.adb, "kill-server"], timeout=min(command_timeout, 8))
            except Exception as exc:
                self.log("adb kill-server failed: %s" % exc)
            try:
                self._run([self.adb, "-a", "-P", "5037", "start-server"], timeout=command_timeout)
            except Exception as exc:
                self.log("adb start-server failed: %s" % exc)
            return self._adb_responding(timeout=verify_timeout)
        for _ in range(max(1, int(wait_attempts))):
            if self._adb_listening_state() == "wildcard":
                return self._adb_responding(timeout=verify_timeout)
            time.sleep(0.25)
        try:
            self._run([self.adb, "-a", "-P", "5037", "start-server"], timeout=command_timeout)
        except Exception as exc:
            self.log("adb start-server failed: %s" % exc)
        return self._adb_responding(timeout=verify_timeout)

    def _adb_responding(self, timeout=5):
        """True when the adb client can talk to the server (a hung server times out)."""
        try:
            self._run([self.adb, "devices"], timeout=timeout)
            return True
        except Exception:
            return False

    def _adb_listening_state(self, tcp_path="/proc/net/tcp", tcp6_path="/proc/net/tcp6"):
        """Classify the :5037 listener as wildcard, loopback, none, or unknown.

        The published 172.17.0.1:5037 is only usable if the daemon binds 0.0.0.0:
        a loopback-only daemon leaves docker-proxy with no backend, so callers get
        connection refused or "protocol fault ... Connection reset by peer" while the
        agent's own HTTP port still answers. That is exactly how android_stealth_browse
        failed on 2026-12-11 — the daemon had been auto-started by a bare `adb` call
        without -a, and nothing re-checked it until the agent restarted.

        "unknown" means no proc table could be read. The read-only guard treats it
        as healthy; the forced recovery path treats it as non-procfs and uses
        kill-server/start-server instead of trusting that guess.
        """
        wildcards = ("00000000", "00000000000000000000000000000000")
        readable = False
        saw_listener = False
        for path in (tcp_path, tcp6_path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    lines = f.readlines()[1:]
            except OSError:
                continue
            readable = True
            for line in lines:
                parts = line.split()
                if len(parts) < 4:
                    continue
                local, state = parts[1], parts[3]
                if state != "0A":  # LISTEN
                    continue
                addr, _, port = local.partition(":")
                if port.upper() != "13AD":  # 5037 (0x13AD; 0x139D is 5021)
                    continue
                saw_listener = True
                if addr.upper() in wildcards:
                    return "wildcard"
        if not readable:
            return "unknown"
        return "loopback" if saw_listener else "none"

    def _adb_listening_all_interfaces(self, tcp_path="/proc/net/tcp", tcp6_path="/proc/net/tcp6"):
        """True when the listener is wildcard, or its state is unreadable.

        Unknown state counts as healthy for read-only callers: never restart a
        possibly working daemon on a guess. The forced recovery path uses
        _adb_listening_state directly and does not treat unknown as verified.
        """
        return self._adb_listening_state(tcp_path, tcp6_path) in ("wildcard", "unknown")

    def _run(self, args, timeout=120, check=False):
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        if check and p.returncode != 0:
            raise RuntimeError("%s failed: %s" % (" ".join(args), (p.stderr or p.stdout).strip()))
        return p

    def _devices(self, timeout=30):
        out = self._run([self.adb, "devices"], timeout=timeout).stdout
        rows = []
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                rows.append(parts[0])
        return rows

    def _booted(self, serial):
        p = self._run([self.adb, "-s", serial, "shell", "getprop", "sys.boot_completed"], timeout=15)
        return p.stdout.strip() == "1"

    def _wait_boot(self, serial, timeout_s=None):
        deadline = time.time() + (timeout_s if timeout_s is not None else self.boot_timeout)
        while time.time() < deadline:
            if self._booted(serial):
                return True
            time.sleep(2)
        return False

    def _cloud_serial(self, dev):
        p = int(dev.get("local_port") or 0)
        return ("localhost:%d" % p) if p > 0 else ""

    def _find_cloud_by_serial(self, serial):
        if not serial:
            return None, None
        for dev_id, dev in self.cloud_devices.items():
            if self._cloud_serial(dev) == serial:
                return dev_id, dev
        return None, None

    def _is_cloud_serial(self, serial):
        if not serial:
            return False
        dev_id, _ = self._find_cloud_by_serial(serial)
        if dev_id:
            return True
        return serial.startswith("localhost:") or serial.startswith("127.0.0.1:")

    def _tunnel_alive(self, dev_id):
        proc = self.cloud_procs.get(dev_id)
        if proc is None:
            return False
        return proc.poll() is None

    def _port_listening(self, port):
        if not port or int(port) <= 0:
            return False
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.4)
        try:
            s.connect(("127.0.0.1", int(port)))
            return True
        except Exception:
            return False
        finally:
            try:
                s.close()
            except Exception:
                pass

    def _allocate_free_local_port(self, preferred=0, exclude_id=""):
        used = {int(d.get("local_port") or 0) for k, d in self.cloud_devices.items() if k != exclude_id}
        if preferred and 1024 <= int(preferred) <= 65535 and int(preferred) not in used and not self._port_listening(preferred):
            return int(preferred)
        # Find an unused ephemeral TCP port on loopback
        for _ in range(25):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
            s.close()
            if port not in used and 1024 <= port <= 65535:
                return port
        raise RuntimeError("unable to allocate free local loopback port for cloud SSH tunnel")

    def _stop_tunnel_locked(self, dev_id):
        proc = self.cloud_procs.pop(dev_id, None)
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def _vsphone_api_call(self, path, body=None, timeout=20):
        token = (self.vsphone_account.get("token") or "").strip()
        uid = (self.vsphone_account.get("user_id") or "").strip()
        if not token:
            raise RuntimeError("vsphone account token is not configured")
        headers = {
            "Token": token,
            "supplierType": "0",
            "clientType": "web",
            "requestSource": "wechat-miniapp",
            "appVersion": "312031434",
            "Content-Type": "application/json",
        }
        if uid:
            headers["userId"] = uid
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            _VSPHONE_API_BASE + "/" + path.lstrip("/"),
            data=data,
            headers=headers,
            method="POST" if body is not None else "GET",
        )
        # VSPhone intermittently answers HTTP 200 + {"code":500,"msg":"System is busy"} or 5xx.
        # Retry with backoff so a transient blip does not fail a whole sync/refresh.
        last_err = None
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    out = json.loads(resp.read().decode("utf-8"))
                if isinstance(out, dict) and out.get("code") in (500, 502, 503, 504) and attempt < 2:
                    last_err = RuntimeError("vsphone busy: %s" % out.get("msg"))
                    time.sleep(1.0 + attempt)
                    continue
                return out
            except urllib.error.HTTPError as exc:
                if exc.code in (500, 502, 503, 504) and attempt < 2:
                    last_err = exc
                    time.sleep(1.0 + attempt)
                    continue
                raise
            except urllib.error.URLError as exc:
                if attempt < 2:
                    last_err = exc
                    time.sleep(1.0 + attempt)
                    continue
                raise
        raise last_err if last_err else RuntimeError("vsphone request failed")

    def _find_vs_cli(self):
        cands = [
            os.environ.get("VS_CLI_BIN") or "",
            os.path.expanduser("~/Library/Application Support/VS-AI/bin/vs"),
            shutil.which("vs") or "",
        ]
        for c in cands:
            if c and os.path.isfile(c) and os.access(c, os.X_OK):
                return c
        return ""

    def _vs_cli_json(self, args, timeout=30):
        if not self.vs_cli:
            return None
        p = subprocess.run([self.vs_cli, *args, "--json"], capture_output=True, text=True, timeout=timeout)
        if p.returncode != 0 or not (p.stdout or "").strip().startswith("{"):
            return None
        return json.loads(p.stdout)

    def _has_vs_refresh_auth(self):
        ak, sk = self._vs_api_credentials()
        return bool(self.vs_cli or (ak and sk) or (self.vsphone_account.get("token") or "").strip())

    def _vsphone_auth_status(self):
        ak, sk = self._vs_api_credentials()
        token = bool((self.vsphone_account.get("token") or "").strip())
        cli = bool(self.vs_cli)
        if cli:
            mode = "cli"
        elif ak and sk:
            mode = "aksk"
        elif token:
            mode = "web_token"
        else:
            mode = "none"
        err = str(self.vsphone_auth_error or "").strip()[:300]
        low = err.lower()
        login_expired = any(m in low for m in ("login expired", "code=2017", "token expired", "token invalid"))
        return {
            "pad_adb_auth": mode,
            "aksk_configured": bool(ak and sk),
            "web_token_configured": token,
            "vs_cli_available": cli,
            "pad_adb_ready": mode in ("cli", "aksk") or (mode == "web_token" and not login_expired),
            "login_expired": login_expired,
            "auth_error": err,
        }

    def _refresh_vsphone_pad_adb_locked(self, dev_id):
        """Zero-copy-paste auto-fetch/auto-refresh of VSPhone SSH+ADB tunnel & SIM/IP metadata.
        Prefers the official AK/SK-authenticated `vs` CLI (up to 7-day tunnel TTL, never expires
        like a web session token) and falls back to the web token API if `vs` is absent."""
        dev = self.cloud_devices.get(dev_id)
        if not dev:
            raise RuntimeError("unknown cloud device %r" % (dev_id,))
        pad_code = (dev.get("pad_code") or "").strip()
        if not pad_code:
            raise RuntimeError("cloud device %s has no pad_code for VSPhone auto-refresh" % dev_id)
        if not self._has_vs_refresh_auth():
            raise RuntimeError(
                "neither vs CLI, VSPhone access_key/secret_key, nor vsphone token configured in device_agent for auto-refresh")

        data = None
        auth_source = ""
        errors = []
        aksk_failed_non_auth = False
        # 1. Permanent AK/SK path via official `vs api adb` (request 7-day / 10080-min TTL)
        if self.vs_cli:
            try:
                self._vs_cli_json([
                    "api", "open-online-adb", "--yes", "--params",
                    json.dumps({"padCodes": [pad_code], "openStatus": 1}),
                ], timeout=25)
                time.sleep(VS_ONLINE_ADB_SETTLE_SECONDS)
            except Exception as exc:
                errors.append("vs CLI open-online-adb: %s" % exc)
                self.log("vs api open-online-adb for %s: %s" % (pad_code, exc))
            for attempt in range(2):
                try:
                    cli_res = self._vs_cli_json([
                        "api", "adb", "--params",
                        json.dumps({"padCode": pad_code, "enable": True, "expireMinutes": 10080}),
                    ], timeout=30)
                    if isinstance(cli_res, dict) and cli_res.get("status") == "succeeded":
                        d = cli_res.get("data")
                        if isinstance(d, list) and d:
                            d = d[0]
                        if isinstance(d, dict) and d.get("command") and d.get("key"):
                            data = d
                            auth_source = "vs CLI"
                            break
                except Exception as exc:
                    errors.append("vs CLI: %s" % exc)
                    self.log("vs api adb attempt %d for %s: %s" % (attempt + 1, pad_code, exc))
                if data is None and attempt == 0:
                    # VSPhone API returns empty/incomplete data when online ADB is off on the pad;
                    # enable it automatically via open-online-adb and retry once.
                    try:
                        self._vs_cli_json([
                            "api", "open-online-adb", "--yes", "--params",
                            json.dumps({"padCodes": [pad_code], "openStatus": 1}),
                        ], timeout=25)
                        time.sleep(2.0)
                    except Exception as exc:
                        self.log("vs api open-online-adb for %s: %s" % (pad_code, exc))

        # 2. Direct AK/SK HMAC padApi path (Linux device-agent has no VS-AI CLI).
        if data is None:
            ak, sk = self._vs_api_credentials()
            if ak and sk:
                try:
                    data = self._vs_api_adb_from_aksk(pad_code)
                    auth_source = "AK/SK padApi"
                except Exception as exc:
                    errors.append("AK/SK padApi: %s" % exc)
                    if not self._is_vsphone_auth_failure(exc):
                        aksk_failed_non_auth = True
                    self.log("vsphone AK/SK padAdb for %s failed: %s" % (pad_code, exc))

        # 3. Web token fallback if CLI and AK/SK are unavailable or failed.
        # Do not fall back when AK/SK failed for a pad-specific reason (e.g.
        # 2020 Instance not found): an expired web token would add a misleading
        # 2017 Login expired error and turn a single stale pad into a global
        # auth failure that aborts the whole candidate loop.
        if data is None and not aksk_failed_non_auth:
            if not (self.vsphone_account.get("token") or "").strip():
                errors.append("web token: not configured")
            else:
                try:
                    res = self._vsphone_api_call("userEquipment/padAdb", {"padCode": pad_code, "enabled": True})
                    d = res.get("data") if isinstance(res, dict) else None
                    if res.get("code") == 200 and (not isinstance(d, dict) or not (d.get("command") or "").strip() or not (d.get("key") or "").strip()):
                        # Auto-enable online ADB on pads where VSPhone returned code=200 with empty data, then retry once.
                        try:
                            self._vsphone_api_call("userEquipment/openOnlineAdb", {"padCodes": [pad_code], "openStatus": 1})
                            time.sleep(2.0)
                            res = self._vsphone_api_call("userEquipment/padAdb", {"padCode": pad_code, "enabled": True})
                            d = res.get("data") if isinstance(res, dict) else None
                        except Exception as exc:
                            self.log("vsphone openOnlineAdb retry for %s: %s" % (pad_code, exc))
                    if res.get("code") != 200 or not isinstance(d, dict) or not str(d.get("command") or "").strip() or not str(d.get("key") or "").strip():
                        errors.append("web token: vsphone padAdb failed for %s (code=%s msg=%s)"
                                      % (pad_code, res.get("code"), res.get("msg")))
                    else:
                        data = d
                        auth_source = "web token"
                except Exception as exc:
                    errors.append("web token: %s" % exc)
                    self.log("vsphone web-token padAdb for %s failed: %s" % (pad_code, exc))
        if data is None:
            detail = "; ".join(errors[:4]) if errors else "no usable VSPhone credentials"
            err_text = "vsphone padAdb failed for %s: %s" % (pad_code, detail)
            if self._is_vsphone_pad_missing_error(err_text):
                with self.lock:
                    self._drop_stale_cloud_device_locked(dev_id, err_text)
            elif self._is_vsphone_auth_failure(err_text):
                with self.lock:
                    self.vsphone_auth_error = err_text[:300]
            raise RuntimeError(err_text)

        raw_cmd = (data.get("command") or "").strip()
        key = (data.get("key") or "").strip()
        expire_at = (data.get("expireTime") or "").strip()
        if not raw_cmd or not key:
            raise RuntimeError("vsphone padAdb returned incomplete command/key for %s" % pad_code)
        parsed = parse_ssh_command(raw_cmd)
        # Keep VSPhone's local port if free, otherwise allocate a conflict-free loopback port.
        local_port = self._allocate_free_local_port(parsed["local_port"], exclude_id=dev_id)
        dev["ssh_user"] = parsed["ssh_user"]
        dev["ssh_host"] = parsed["ssh_host"]
        dev["ssh_port"] = parsed["ssh_port"]
        dev["local_port"] = local_port
        dev["remote_target"] = parsed["remote_target"]
        dev["ssh_key"] = key
        dev["expire_at"] = expire_at

        # Best-effort enrich with SIM / virtual phone number / public IP / timezone / GPS.
        info_data = {}
        try:
            if (self.vsphone_account.get("token") or "").strip():
                info = self._vsphone_api_call("utils/padInfo", {"padCode": pad_code})
                if info.get("code") == 200 and isinstance(info.get("data"), dict):
                    info_data = info["data"]
        except Exception:
            pass
        ak, sk = self._vs_api_credentials()
        if not info_data and ak and sk:
            try:
                info_data = self._vs_api_pad_info_from_aksk(pad_code)
            except Exception:
                info_data = {}
        if isinstance(info_data, dict) and info_data:
            meta = dev.setdefault("meta", {})
            for api_key, meta_key in (
                ("phoneNumber", "phone_number"),
                ("simCountry", "sim_country"),
                ("simIso", "sim_carrier"),
                ("publicIp", "public_ip"),
                ("timeZone", "timezone"),
                ("padImei", "imei"),
            ):
                if info_data.get(api_key):
                    meta[meta_key] = str(info_data[api_key])
        self._save_cloud_devices()
        with self.lock:
            self.vsphone_auth_error = ""
        self.log("auto-refreshed VSPhone SSH+ADB credentials via %s for %s (port=%d exp=%s)"
                 % (auth_source or "unknown", pad_code, local_port, expire_at))

    def _vs_api_credentials(self):
        """AK/SK for direct V2 VSPhone API auth: env override, else state file.

        The state file is mode 0600 and never returned over HTTP. This is only a
        fallback for hosts where the official `vs` CLI is not installed (the
        remote device-agent container is Linux, while VS-AI packages only ship
        macOS/Windows builds).
        """
        ak = (os.environ.get("VS_ACCESS_KEY") or "").strip()
        sk = (os.environ.get("VS_SECRET_KEY") or "").strip()
        if not (ak and sk):
            with self.lock:
                ak = str(self.vsphone_account.get("access_key") or "").strip()
                sk = str(self.vsphone_account.get("secret_key") or "").strip()
        return ak, sk

    def _vs_v2_post(self, path, body, timeout=25):
        """Call a VSPhone V2 endpoint with X-Access-Key/X-Timestamp/X-Sign.

        V2 signString = SK + timestamp + path + compact JSON body, signed with
        lower-hex SHA-256 (VSPhone OpenAPI V2 contract). `stsTokenByPadCode` is
        a regular endpoint (not activation/batch-query), so V2 auth applies.
        """
        ak, sk = self._vs_api_credentials()
        if not (ak and sk):
            raise RuntimeError(
                "official vs CLI is unavailable or returned no token and no VS access_key/secret_key is configured in device_agent state or env; cannot mint WebRTC token"
            )
        raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False)
        ts = str(int(time.time()))
        sign = hashlib.sha256((sk + ts + path + raw).encode("utf-8")).hexdigest()
        req = urllib.request.Request(
            "https://api.vsphone.com" + path,
            data=raw.encode("utf-8"),
            headers={
                "X-Access-Key": ak,
                "X-Timestamp": ts,
                "X-Sign": sign,
                "Content-Type": "application/json",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    @staticmethod
    def _extract_pad_adb_data(res):
        """Extract {command,key,expireTime} from CLI/web/V2 padAdb response shapes."""
        if not isinstance(res, dict) or res.get("code") != 200:
            return None
        data = res.get("data")
        if isinstance(data, list) and data:
            data = data[0]
        if not isinstance(data, dict):
            return None
        if not str(data.get("command") or "").strip() or not str(data.get("key") or "").strip():
            return None
        return data

    def _vs_api_adb_from_aksk(self, pad_code):
        # padApi/adb hands back tunnel credentials even while online ADB is off;
        # SSH then accepts the local connection but immediately closes each
        # forwarded channel, which surfaces as "adb connect ... failed". Enable
        # online ADB explicitly first so the tunnel has a live ADB endpoint.
        self._vs_api_open_online_adb_from_aksk(pad_code)
        time.sleep(VS_ONLINE_ADB_SETTLE_SECONDS)
        path = "/vsphone/api/padApi/adb"
        res = self._vs_v2_post(path, {
            "padCode": pad_code,
            "enable": True,
            "expireMinutes": VS_PAD_ADB_TTL_MINUTES,
        }, timeout=30)
        data = self._extract_pad_adb_data(res)
        if data is None and res.get("code") == 200:
            # ADB can still be starting after openOnlineAdb; retry once.
            time.sleep(2.0)
            res = self._vs_v2_post(path, {
                "padCode": pad_code,
                "enable": True,
                "expireMinutes": VS_PAD_ADB_TTL_MINUTES,
            }, timeout=30)
            data = self._extract_pad_adb_data(res)
        if res.get("code") != 200:
            raise RuntimeError("vsphone AK/SK padAdb failed for %s (code=%s msg=%s)"
                               % (pad_code, res.get("code"), res.get("msg")))
        if data is None:
            raise RuntimeError("vsphone AK/SK padAdb returned incomplete credentials for %s" % pad_code)
        return data

    def _vs_api_open_online_adb_from_aksk(self, pad_code):
        res = self._vs_v2_post("/vsphone/api/padApi/openOnlineAdb",
                               {"padCodes": [pad_code], "openStatus": 1}, timeout=25)
        if not isinstance(res, dict):
            raise RuntimeError("vsphone AK/SK openOnlineAdb returned unreadable response for %s" % pad_code)
        if res.get("code") != 200:
            raise RuntimeError("vsphone AK/SK openOnlineAdb failed for %s (code=%s msg=%s)"
                               % (pad_code, res.get("code"), res.get("msg")))
        data = res.get("data")
        entries = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            entry_pad = str(entry.get("padCode") or "").strip()
            if entry_pad and entry_pad != pad_code:
                continue
            err_msg = str(entry.get("errorMsg") or "").strip()
            result = str(entry.get("taskResult") or "").strip().lower()
            if err_msg or result in ("fail", "failed", "error"):
                raise RuntimeError("vsphone AK/SK openOnlineAdb failed for %s: %s"
                                   % (pad_code, err_msg or result))
        return res

    def _vs_api_pad_info_from_aksk(self, pad_code):
        res = self._vs_v2_post("/vsphone/api/padApi/padInfo", {"padCode": pad_code}, timeout=20)
        if not isinstance(res, dict) or res.get("code") != 200:
            raise RuntimeError("vsphone AK/SK padInfo failed (code=%s msg=%s)"
                               % (res.get("code") if isinstance(res, dict) else "?",
                                  res.get("msg") if isinstance(res, dict) else "?"))
        data = res.get("data")
        if isinstance(data, list) and data:
            data = data[0]
        if not isinstance(data, dict):
            return {}
        detail = data.get("detail")
        if isinstance(detail, dict):
            merged = dict(detail)
            merged.update(data)
            return merged
        return data

    def _vs_api_infos_aksk(self):
        """List account pads with AK/SK HMAC auth (no expiring web token)."""
        pads = []
        page = 1
        rows = 100
        while page <= 50:
            res = self._vs_v2_post("/vsphone/api/padApi/infos",
                                   {"page": page, "rows": rows}, timeout=25)
            if not isinstance(res, dict) or res.get("code") != 200:
                raise RuntimeError("vsphone AK/SK infos failed (code=%s msg=%s)"
                                   % (res.get("code") if isinstance(res, dict) else "?",
                                      res.get("msg") if isinstance(res, dict) else "?"))
            data = res.get("data") or {}
            page_data = data.get("pageData") or []
            if not isinstance(page_data, list) or not page_data:
                break
            pads.extend(page_data)
            page += 1
            total_page = int(data.get("totalPage") or 0)
            if total_page and page > total_page:
                break
            if len(page_data) < rows:
                break
        return pads

    @staticmethod
    def _rtc_token_from_data(data):
        """Extract the token string from a CLI/V2 stsTokenByPadCode data payload."""
        if isinstance(data, list) and data:
            data = data[0]
        token = (data.get("token") if isinstance(data, dict) else (data if isinstance(data, str) else "")) or ""
        return token if isinstance(token, str) else str(token)

    def get_cloud_rtc_token(self, req):
        """Mint a short-lived single-pad WebRTC SDK token.

        Prefer the official `vs api sts-token-by-pad-code` CLI when installed.
        On hosts without that CLI (the Linux device-agent container), fall back
        to the same VSPhone endpoint via direct V2 AK/SK auth.
        """
        pad_code = (req.get("pad_code") or req.get("id") or req.get("device_id") or "").strip()
        if not pad_code:
            raise ValueError("pad_code is required")
        with self.lock:
            dev = self.cloud_devices.get(pad_code)
            if dev and dev.get("pad_code"):
                pad_code = dev["pad_code"]
            user_id = (self.vsphone_account.get("user_id") or "").strip()
        res = None
        if self.vs_cli:
            res = self._vs_cli_json(
                ["api", "sts-token-by-pad-code", "--params", json.dumps({"padCode": pad_code})],
                timeout=25,
            )
        token = ""
        if isinstance(res, dict) and res.get("status") == "succeeded":
            token = self._rtc_token_from_data(res.get("data"))
        if not token:
            # CLI absent (Linux container), failed, or returned success with no
            # usable token: use the direct V2 API.
            try:
                v2 = self._vs_v2_post(
                    "/vsphone/api/padApi/stsTokenByPadCode", {"padCode": pad_code}, timeout=25
                )
            except RuntimeError:
                raise
            except urllib.error.HTTPError as exc:
                raise RuntimeError(
                    "vs API stsTokenByPadCode failed for %s: HTTP %s"
                    % (pad_code, getattr(exc, "code", "?"))
                )
            except Exception as exc:
                raise RuntimeError(
                    "vs API stsTokenByPadCode failed for %s: %s" % (pad_code, exc)
                )
            if not isinstance(v2, dict) or v2.get("code") != 200:
                code = v2.get("code") if isinstance(v2, dict) else "?"
                msg = str(v2.get("msg") if isinstance(v2, dict) else v2)[:120]
                raise RuntimeError(
                    "vs API stsTokenByPadCode failed for %s (code=%s msg=%s)"
                    % (pad_code, code, msg)
                )
            token = self._rtc_token_from_data(v2.get("data"))
        if not token:
            raise RuntimeError("vs API stsTokenByPadCode returned empty token for %s" % pad_code)
        return {
            "ok": True,
            "pad_code": pad_code,
            "token": token,
            "user_id": user_id or "obsidra-operator",
            "base_url": "https://openapi-hk.armcloud.net",
        }

    def sync_vsphone_fleet(self, req):
        token = (req.get("token") or "").strip()
        user_id = str(req.get("user_id") or "").strip()
        access_key = (req.get("access_key") or "").strip()
        secret_key = (req.get("secret_key") or "").strip()
        with self.lock:
            if token:
                self.vsphone_account["token"] = token
            if user_id:
                self.vsphone_account["user_id"] = user_id
            if access_key:
                self.vsphone_account["access_key"] = access_key
            if secret_key:
                self.vsphone_account["secret_key"] = secret_key
            if token or user_id or access_key or secret_key:
                self._save_vsphone_account()
        raw_pads = []
        sync_errors = []
        list_succeeded = False
        if self.vs_cli:
            try:
                cli_res = self._vs_cli_json(["device", "list"], timeout=30)
                if isinstance(cli_res, dict) and cli_res.get("status") == "succeeded" and isinstance(cli_res.get("data"), list):
                    raw_pads = cli_res["data"]
                    list_succeeded = True
            except Exception as exc:
                sync_errors.append("vs CLI list: %s" % exc)
                self.log("vs device list failed, trying AK/SK/web token: %s" % exc)
        if not raw_pads:
            ak, sk = self._vs_api_credentials()
            if ak and sk:
                try:
                    raw_pads = self._vs_api_infos_aksk()
                    list_succeeded = True
                except Exception as exc:
                    sync_errors.append("AK/SK infos: %s" % exc)
                    self.log("vsphone AK/SK infos failed, trying web token: %s" % exc)
        if not raw_pads:
            if (self.vsphone_account.get("token") or "").strip():
                try:
                    res = self._vsphone_api_call("userEquipment/list?supplierType=-1&queryAuthorizedEquipments=true")
                    if res.get("code") != 200:
                        sync_errors.append("web token: userEquipment/list failed (code=%s msg=%s)"
                                           % (res.get("code"), res.get("msg")))
                    else:
                        list_succeeded = True
                        for grp in (res.get("data") or []):
                            if isinstance(grp, dict) and isinstance(grp.get("userPads"), list):
                                raw_pads.extend(grp["userPads"])
                except Exception as exc:
                    sync_errors.append("web token: %s" % exc)
                    self.log("vsphone web-token fleet list failed: %s" % exc)
            else:
                sync_errors.append("web token: not configured")
        if not list_succeeded:
            detail = "; ".join(sync_errors[:4]) if sync_errors else "no VSPhone auth configured"
            err_text = "vsphone fleet sync failed: %s" % detail
            if self._is_vsphone_auth_failure(err_text):
                with self.lock:
                    self.vsphone_auth_error = err_text[:300]
            raise RuntimeError(err_text)

        synced = 0
        listed_pads = set()
        for p in raw_pads:
            pad_code = (p.get("padCode") or "").strip()
            if not pad_code or not _ID_RE.match(pad_code):
                continue
            listed_pads.add(pad_code)
            prev = self.cloud_devices.get(pad_code) or {}
            meta = dict(prev.get("meta") or {})
            raw_ver = str(p.get("androidVersion") or p.get("imageVersion") or "").strip()
            ver = raw_ver.lower().removeprefix("android") if raw_ver.lower().startswith("android") else raw_ver
            region = str(p.get("armCountryMsg") or "").strip()
            cc = str(p.get("countryCode") or "").strip()
            tier = str(p.get("configName") or "").strip()
            if ver:
                meta["android_version"] = ver
            if region:
                meta["region"] = region
            if cc:
                meta["country_code"] = cc
            if tier:
                meta["tier"] = tier
            # AK/SK padApi/infos omits region/tier/android aliases; preserve the
            # richer metadata we already have instead of blanking it out.
            ver_eff = ver or str(prev.get("android_version") or "")
            region_eff = region or str(prev.get("region") or "")
            cc_eff = cc or str(prev.get("country_code") or "")
            tier_eff = tier or str(prev.get("tier") or "")
            self.cloud_devices[pad_code] = {
                "provider": "vsphone",
                "pad_code": pad_code,
                "label": "%s Android %s (%s)" % (tier_eff or "VSPhone", ver_eff or "?", region_eff or cc_eff or "Cloud"),
                "android_version": ver_eff,
                "region": region_eff,
                "country_code": cc_eff,
                "tier": tier_eff,
                "pad_expire_ms": int(p.get("signExpirationTimeTamp") or prev.get("pad_expire_ms") or 0),
                "ssh_user": prev.get("ssh_user", "s"),
                "ssh_host": prev.get("ssh_host", ""),
                "ssh_port": int(prev.get("ssh_port") or 1824),
                "local_port": int(prev.get("local_port") or 0),
                "remote_target": prev.get("remote_target", "localhost:1"),
                "ssh_key": prev.get("ssh_key", ""),
                "expire_at": prev.get("expire_at", ""),
                "meta": meta,
                "last_connected_at": int(prev.get("last_connected_at") or 0),
            }
            synced += 1
        # The sync result is authoritative for pads currently returned by
        # VSPhone. Drop stale unleased/unconnected records left from an earlier
        # list so the candidate picker does not keep trying pads that no longer
        # exist; keep anything leased, pending, or still tunnelled.
        with self.lock:
            leased_devs = {str(l.get("device_id") or "") for l in self.leases.values()}
            leased_sers = set(self.leases.keys())
            for dev_id in list(self.cloud_devices.keys()):
                dev = self.cloud_devices[dev_id]
                pad_code = str(dev.get("pad_code") or "").strip()
                if pad_code in listed_pads:
                    continue
                serial = self._cloud_serial(dev)
                held = (
                    dev_id in self.pending_leases
                    or dev_id in leased_devs
                    or (serial and serial in leased_sers)
                    or self._tunnel_alive(dev_id)
                )
                if not held:
                    self.cloud_devices.pop(dev_id, None)
                    self.log("fleet sync removed stale cloud device %s (pad %s not listed by VSPhone)" % (dev_id, pad_code))
        self._save_cloud_devices()
        with self.lock:
            self.vsphone_auth_error = ""
        connected = set(self._devices())
        items = [self._sanitize_cloud_record(k, v, connected) for k, v in sorted(self.cloud_devices.items())]
        return {"ok": True, "synced_count": synced, "total_cloud_devices": len(items), "devices": items}

    def _probe_device_meta(self, serial):
        cmd = (
            "echo abi=$(getprop ro.product.cpu.abi); "
            "echo release=$(getprop ro.build.version.release); "
            "echo sdk=$(getprop ro.build.version.sdk); "
            "echo manufacturer=$(getprop ro.product.manufacturer); "
            "echo model=$(getprop ro.product.model); "
            "echo qemu=$(getprop ro.kernel.qemu); "
            "echo hardware=$(getprop ro.hardware); "
            "echo uid=$(id -u 2>/dev/null || true); "
            "echo su=$(su -c id 2>/dev/null || su 0 id 2>/dev/null || true)"
        )
        p = self._run([self.adb, "-s", serial, "shell", cmd], timeout=15)
        kv = {}
        for line in (p.stdout or "").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        is_emu = bool(kv.get("qemu") == "1" or "ranchu" in kv.get("hardware", "").lower() or "goldfish" in kv.get("hardware", "").lower())
        rooted = (kv.get("uid") == "0") or ("uid=0(" in kv.get("su", ""))
        return {
            "abi": kv.get("abi", ""),
            "android_version": kv.get("release", ""),
            "sdk": kv.get("sdk", ""),
            "manufacturer": kv.get("manufacturer", ""),
            "model": kv.get("model", ""),
            "is_emulator": is_emu,
            "rooted": rooted,
        }

    def _needs_credential_refresh(self, dev):
        if not dev.get("ssh_host") or not dev.get("ssh_key") or not int(dev.get("local_port") or 0):
            return True
        exp = parse_expire_epoch(dev.get("expire_at"))
        if exp > 0 and time.time() >= (exp - 900):
            return True
        return False

    def _open_ssh_and_adb_locked(self, dev_id, dev):
        serial = self._cloud_serial(dev)
        if not self.ssh:
            raise RuntimeError("ssh binary not found on host; cannot open cloud device tunnel")

        self._stop_tunnel_locked(dev_id)
        if serial:
            self._run([self.adb, "disconnect", serial], timeout=10)
        if self._port_listening(dev["local_port"]):
            # Reassign a clean loopback port automatically instead of failing on port clash.
            dev["local_port"] = self._allocate_free_local_port(0, exclude_id=dev_id)
            serial = self._cloud_serial(dev)
            self._save_cloud_devices()

        self._ensure_askpass_helper()
        env = os.environ.copy()
        if dev.get("ssh_key"):
            env["OBSIDRA_SSH_KEY"] = dev["ssh_key"]
            env["SSH_ASKPASS"] = self.askpass_path
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env["DISPLAY"] = ":0"

        cmd = [
            self.ssh,
            "-oStrictHostKeyChecking=accept-new",
            "-oUserKnownHostsFile=%s" % self.known_hosts_path,
            "-oBatchMode=%s" % ("no" if dev.get("ssh_key") else "yes"),
            "-oNumberOfPasswordPrompts=1",
            "-oConnectTimeout=15",
            "-oServerAliveInterval=30",
            "-oServerAliveCountMax=3",
            "-oExitOnForwardFailure=yes",
            "%s@%s" % (dev["ssh_user"], dev["ssh_host"]),
            "-p", str(int(dev["ssh_port"])),
            "-L", "127.0.0.1:%d:%s" % (int(dev["local_port"]), dev["remote_target"]),
            "-N",
        ]
        self.log("opening cloud SSH tunnel id=%s target=%s@%s:%s -> localhost:%s" % (
            dev_id, dev["ssh_user"], dev["ssh_host"], dev["ssh_port"], dev["local_port"]))
        proc = subprocess.Popen(
            cmd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        self.cloud_procs[dev_id] = proc

        listening = False
        deadline = time.time() + 18.0
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            if self._port_listening(dev["local_port"]):
                listening = True
                break
            time.sleep(0.35)

        if not listening:
            self._stop_tunnel_locked(dev_id)
            err_txt = ""
            try:
                _, stderr_b = proc.communicate(timeout=2)
                err_txt = (stderr_b or b"").decode(errors="ignore").strip()
            except Exception:
                pass
            if dev.get("ssh_key") and dev["ssh_key"] in err_txt:
                err_txt = err_txt.replace(dev["ssh_key"], "[REDACTED]")
            raise RuntimeError("cloud SSH tunnel failed for %s: %s" % (dev_id, err_txt[:300]))

        c = self._run([self.adb, "connect", serial], timeout=20)
        if "connected" not in (c.stdout + c.stderr).lower():
            self._stop_tunnel_locked(dev_id)
            raise RuntimeError("adb connect %s failed: %s" % (serial, (c.stdout + c.stderr).strip()[:300]))

        ready = False
        for _ in range(12):
            if serial in self._devices() and self._booted(serial):
                ready = True
                break
            time.sleep(1.0)
        if not ready:
            self._run([self.adb, "disconnect", serial], timeout=10)
            self._stop_tunnel_locked(dev_id)
            raise RuntimeError("cloud device %s connected TCP but did not reach ADB device state" % serial)

        probed = self._probe_device_meta(serial)
        meta = dict(dev.get("meta") or {})
        meta.update({k: v for k, v in probed.items() if v != "" or k in ("is_emulator", "rooted")})
        dev["meta"] = meta
        if probed.get("android_version"):
            dev["android_version"] = probed["android_version"]
        dev["last_connected_at"] = int(time.time())
        self._save_cloud_devices()
        return serial, meta

    def _connect_cloud_locked(self, dev_id):
        if dev_id not in self.cloud_devices:
            raise RuntimeError("unknown cloud device %r" % (dev_id,))
        dev = self.cloud_devices[dev_id]
        serial = self._cloud_serial(dev)

        # Fast-path: already connected, live, and not expired
        if serial and not self._needs_credential_refresh(dev) and self._tunnel_alive(dev_id) and self._port_listening(dev["local_port"]):
            if serial in self._devices() and self._booted(serial):
                return serial, dev.get("meta") or {}

        can_refresh = bool((dev.get("pad_code") or "").strip() and self._has_vs_refresh_auth())
        refreshed = False
        if self._needs_credential_refresh(dev):
            if can_refresh:
                self._refresh_vsphone_pad_adb_locked(dev_id)
                refreshed = True
            elif not dev.get("ssh_host") or not dev.get("ssh_key"):
                raise RuntimeError("cloud device %s has no SSH tunnel credentials and no VSPhone auth configured for auto-refresh" % dev_id)

        try:
            return self._open_ssh_and_adb_locked(dev_id, dev)
        except Exception as first_err:
            if can_refresh and not refreshed:
                self.log("retrying %s after auto-refreshing VSPhone 24h credentials (previous error: %s)" % (dev_id, first_err))
                self._refresh_vsphone_pad_adb_locked(dev_id)
                return self._open_ssh_and_adb_locked(dev_id, dev)
            raise

    def _cleanup_cloud_device_locked(self, serial, cleanup_package=""):
        # Non-destructive cleanup: reset proxy, clear reverse/forward ports, stop frida-server cleanly (`-x`, never `-f`!).
        # Stop the companion's per-app VPN and one-shot UI driver before removing
        # reverse rules; force-stop is safe here because the task is being released.
        try:
            self._run([self.adb, "-s", serial, "shell", "am", "force-stop", "com.baiz.capture"], timeout=10)
        except Exception:
            pass
        try:
            self._run([self.adb, "-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0"], timeout=15)
        except Exception:
            pass
        try:
            self._run([self.adb, "-s", serial, "reverse", "--remove-all"], timeout=15)
        except Exception:
            pass
        try:
            self._run([self.adb, "-s", serial, "forward", "--remove-all"], timeout=15)
        except Exception:
            pass
        try:
            self._run([self.adb, "-s", serial, "shell", "pkill -x frida-server 2>/dev/null || killall frida-server 2>/dev/null || true"], timeout=10)
        except Exception:
            pass
        # Remove platform artifacts from /data/local/tmp: hardened apps scan that directory for
        # root/tamper indicators (live proof: Pay-Lite root-guards on leftover frida-server / CA files).
        try:
            self._run([self.adb, "-s", serial, "shell",
                       "rm -rf /data/local/tmp/frida-server /data/local/tmp/frida-server.gz "
                       "/data/local/tmp/obsidra_cacerts /data/local/tmp/obsidra_install.apk "
                       "/data/local/tmp/obsidra_companion.apk "
                       "/data/local/tmp/*.0 2>/dev/null || true"], timeout=15)
        except Exception:
            pass
        if cleanup_package:
            try:
                self._run([self.adb, "-s", serial, "shell", "pm", "clear", cleanup_package], timeout=20)
            except Exception:
                pass

    def _pop_expired_leases_locked(self):
        """Pop and persist expired leases under self.lock without running slow ADB I/O under the lock."""
        now = time.time()
        expired = []
        for serial, lease in list(self.leases.items()):
            ttl = int(lease.get("lease_seconds") or self.lease_ttl)
            if ttl <= 0:
                continue
            if now - float(lease.get("leased_at") or 0) >= ttl:
                dev_id, _ = self._find_cloud_by_serial(serial)
                expired.append((serial, lease, dev_id))
                self.leases.pop(serial, None)
        if expired:
            self._save_leases()
        return expired

    def _teardown_released_serial(self, serial, dev_id, cleanup_package=""):
        lock_key = dev_id or serial or "__local__"
        with self._device_lock(lock_key):
            try:
                if serial and serial in self._devices():
                    self._cleanup_cloud_device_locked(serial, cleanup_package)
                if serial:
                    self._run([self.adb, "disconnect", serial], timeout=10)
            except Exception:
                pass
            if dev_id:
                with self.lock:
                    self._stop_tunnel_locked(dev_id)

    def _reap_expired_leases(self):
        """Reap expired leases: fast pop under self.lock, slow ADB/SSH teardown outside self.lock."""
        with self.lock:
            expired = self._pop_expired_leases_locked()
        now = time.time()
        for serial, lease, dev_id in expired:
            self.log("lease expired for %s (task %s, held %ds); releasing"
                     % (serial, lease.get("task_id") or "-", int(now - float(lease.get("leased_at") or 0))))
            self._teardown_released_serial(serial, dev_id)
        return [s for s, _, _ in expired]

    @staticmethod
    def _lease_owner_matches_task(owner, task_id):
        """True when a lease owner belongs to task_id.

        android_stealth_browse leases under "stealth-<taskRef>-<hex>" so an
        isolated browser run never steals another task's pad. Task-scoped
        release/reuse must treat that owner as the same task, or every stealth
        lease wedges the pad until TTL and blocks the task's own ensure.
        """
        owner = str(owner or "").strip()
        task_id = str(task_id or "").strip()
        if not owner or not task_id:
            return False
        if owner == task_id:
            return True
        def stealth_ref(value):
            prefix = "stealth-"
            if not value.startswith(prefix):
                return ""
            rest = value[len(prefix):]
            i = rest.rfind("-")
            if i <= 0 or i == len(rest) - 1:
                return ""
            base, suffix = rest[:i], rest[i + 1:]
            if not all(c in "0123456789abcdef" for c in suffix):
                return ""
            return base

        owner_ref = stealth_ref(owner) or owner
        task_ref = stealth_ref(task_id) or task_id
        return owner_ref == task_ref

    def _check_lease_conflict_locked(self, dev_id, task_id, force=False):
        """Prevent double-booking a pad already leased or reserved by another task."""
        if force:
            return
        pending_owner = self.pending_leases.get(dev_id)
        if pending_owner and (not task_id or not self._lease_owner_matches_task(pending_owner, task_id)):
            raise RuntimeError("cloud device %s is currently leased by task %s (in-flight)" % (dev_id, pending_owner))
        dev = self.cloud_devices.get(dev_id)
        ser = self._cloud_serial(dev) if dev else ""
        lease = self.leases.get(ser) if ser else None
        if not lease:
            for l in self.leases.values():
                if l.get("device_id") == dev_id:
                    lease = l
                    break
        if lease:
            owner = str(lease.get("task_id") or "")
            if owner and (not task_id or not self._lease_owner_matches_task(owner, task_id)):
                raise RuntimeError("cloud device %s is currently leased by task %s" % (dev_id, owner))

    def release_leases_by_task(self, req):
        """Release every lease owned by a task (called when a task stops, so pads never wedge)."""
        task_id = str(req.get("task_id") or "").strip()
        if not task_id:
            raise ValueError("task_id is required")
        to_release = []
        with self.lock:
            for serial, lease in list(self.leases.items()):
                if not self._lease_owner_matches_task(lease.get("task_id"), task_id):
                    continue
                dev_id, _ = self._find_cloud_by_serial(serial)
                if not dev_id:
                    dev_id = lease.get("device_id") or None
                self.leases.pop(serial, None)
                to_release.append((serial, dev_id))
            if to_release:
                self._save_leases()
        released = []
        for serial, dev_id in to_release:
            self._teardown_released_serial(serial, dev_id)
            released.append({"serial": serial, "device_id": dev_id or ""})
        return {"ok": True, "task_id": task_id, "released": released}

    def _sanitize_cloud_record(self, dev_id, dev, connected_serials=None):
        full_serial = self._cloud_serial(dev)
        alive = bool(full_serial and self._tunnel_alive(dev_id) and self._port_listening(dev.get("local_port")))
        # Never hand out a serial for a dead tunnel: hosts would `adb -s localhost:<dead>` and hang.
        serial = full_serial if alive else ""
        adb_ready = bool(alive and (full_serial in connected_serials if connected_serials is not None else full_serial in self._devices()))
        lease = self.leases.get(full_serial) if full_serial else None
        if not lease:
            for l in self.leases.values():
                if l.get("device_id") == dev_id:
                    lease = l
                    break
        leased_by = (lease.get("task_id", "") if lease else "") or self.pending_leases.get(dev_id, "")
        cooldown_until = float(self.pad_cooldown_until.get(dev_id) or 0)
        cooldown_seconds = max(0, int(cooldown_until - time.time())) if cooldown_until else 0
        return {
            "id": dev_id,
            "provider": dev.get("provider", "vsphone"),
            "pad_code": dev.get("pad_code", ""),
            "label": dev.get("label", dev_id),
            "android_version": dev.get("android_version") or (dev.get("meta") or {}).get("android_version", ""),
            "region": dev.get("region") or (dev.get("meta") or {}).get("region", ""),
            "country_code": dev.get("country_code") or (dev.get("meta") or {}).get("country_code", ""),
            "tier": dev.get("tier") or (dev.get("meta") or {}).get("tier", ""),
            "serial": serial,
            "ssh_host": dev.get("ssh_host", ""),
            "ssh_port": dev.get("ssh_port", 1824),
            "ssh_user": dev.get("ssh_user", "s"),
            "local_port": dev.get("local_port", 0),
            "remote_target": dev.get("remote_target", "localhost:1"),
            "key_set": bool(dev.get("ssh_key")),
            "auto_refresh_ready": bool((dev.get("pad_code") or "").strip() and self._has_vs_refresh_auth()),
            "expire_at": dev.get("expire_at", ""),
            "pad_expire_ms": int(dev.get("pad_expire_ms") or 0),
            "tunnel_alive": alive,
            "connected": adb_ready,
            "leased_by": leased_by,
            # Fleet availability: a pad in padAdb cooldown or with a lease/pending
            # reservation is not idle even though it has no durable lease. /health
            # consumers used leased_by alone and reported "9/15 idle" while every
            # candidate was cooling down or failing, masking the real error.
            "cooldown_seconds": cooldown_seconds,
            "available": bool(not leased_by and cooldown_seconds == 0),
            "meta": dev.get("meta") or {},
            "last_connected_at": dev.get("last_connected_at", 0),
        }

    def list_cloud_devices(self):
        self._reap_expired_leases()
        connected = set(self._devices())
        with self.lock:
            items = [self._sanitize_cloud_record(k, v, connected) for k, v in sorted(self.cloud_devices.items())]
            auth = self._vsphone_auth_status()
            return {
                "ok": True,
                "vsphone_auto_refresh": auth["pad_adb_ready"],
                "vsphone_pad_adb_ready": auth["pad_adb_ready"],
                "vsphone_pad_adb_auth": auth["pad_adb_auth"],
                "vsphone_aksk_configured": auth["aksk_configured"],
                "vsphone_web_token_configured": auth["web_token_configured"],
                "vsphone_login_expired": auth["login_expired"],
                "vsphone_auth_error": auth["auth_error"],
                "devices": items,
            }

    def register_cloud_device(self, req):
        raw_cmd = (req.get("ssh_command") or "").strip()
        if raw_cmd:
            parsed = parse_ssh_command(raw_cmd)
        else:
            parsed = validate_cloud_tunnel_params(
                req.get("ssh_user", "s"),
                req.get("ssh_host", ""),
                req.get("ssh_port", 22),
                req.get("local_port", 0),
                req.get("remote_target", "localhost:1"),
            )
        pad_code = (req.get("pad_code") or "").strip()
        dev_id = (req.get("id") or pad_code or ("cloud-%s-%d" % (parsed["ssh_host"].replace(".", "-"), parsed["local_port"]))).strip()
        if not _ID_RE.match(dev_id):
            raise ValueError("invalid cloud device id %r" % (dev_id,))
        ssh_key = (req.get("ssh_key") or "").strip()
        provider = (req.get("provider") or "vsphone").strip() or "vsphone"
        label = (req.get("label") or pad_code or dev_id).strip()
        expire_at = (req.get("expire_at") or "").strip()
        connect_now = bool(req.get("connect", False))

        with self.lock:
            prev = self.cloud_devices.get(dev_id) or {}
            # IN-2: a stored SSH password is scoped to the host/port it was
            # registered for. Re-registering to a different ssh_host/ssh_port
            # without resubmitting the key must DROP it, never replay the old
            # password to the new host. Same host/port keeps the stored key.
            endpoint_changed = bool(prev) and (
                prev.get("ssh_host") != parsed["ssh_host"]
                or prev.get("ssh_port") != parsed["ssh_port"]
            )
            if not ssh_key and prev.get("ssh_key") and not endpoint_changed:
                ssh_key = prev["ssh_key"]
            if prev and (prev.get("ssh_host") != parsed["ssh_host"] or prev.get("ssh_port") != parsed["ssh_port"] or prev.get("local_port") != parsed["local_port"] or prev.get("ssh_key") != ssh_key):
                old_serial = self._cloud_serial(prev)
                self._stop_tunnel_locked(dev_id)
                if old_serial:
                    self._run([self.adb, "disconnect", old_serial], timeout=10)
                    self.leases.pop(old_serial, None)
            self.cloud_devices[dev_id] = {
                "provider": provider,
                "pad_code": pad_code or prev.get("pad_code", ""),
                "label": label,
                "android_version": prev.get("android_version", ""),
                "region": prev.get("region", ""),
                "country_code": prev.get("country_code", ""),
                "tier": prev.get("tier", ""),
                "pad_expire_ms": int(prev.get("pad_expire_ms") or 0),
                "ssh_user": parsed["ssh_user"],
                "ssh_host": parsed["ssh_host"],
                "ssh_port": parsed["ssh_port"],
                "local_port": parsed["local_port"],
                "remote_target": parsed["remote_target"],
                "ssh_key": ssh_key,
                "expire_at": expire_at,
                "meta": prev.get("meta") or {},
                "last_connected_at": prev.get("last_connected_at", 0),
            }
            # Fresh registration is the operator's explicit retry signal: clear any padAdb cooldown.
            self.pad_adb_failures.pop(dev_id, None)
            self.pad_cooldown_until.pop(dev_id, None)
            self._save_cloud_devices()
            if connect_now:
                self._connect_cloud_locked(dev_id)
            rec = self._sanitize_cloud_record(dev_id, self.cloud_devices[dev_id])
            return {"ok": True, "device": rec}

    def connect_cloud_device(self, req):
        dev_id = (req.get("id") or req.get("device_id") or req.get("pad_code") or "").strip()
        android_version = str(req.get("android_version") or "").strip()
        region = (req.get("region") or "").strip()
        task_id = str(req.get("task_id") or "").strip()
        force = bool(req.get("force", False))
        self._reap_expired_leases()

        if dev_id:
            with self.lock:
                if dev_id not in self.cloud_devices:
                    raise RuntimeError("unknown cloud device %r" % (dev_id,))
                self._check_lease_conflict_locked(dev_id, task_id, force=force)
                self._raise_if_pad_cooling_down_locked(dev_id)
                self.pending_leases[dev_id] = task_id or "__connect__"
            try:
                with self._device_lock(dev_id):
                    self._connect_cloud_locked(dev_id)
                self._note_cloud_connect_success(dev_id)
                with self.lock:
                    rec = self._sanitize_cloud_record(dev_id, self.cloud_devices[dev_id])
                    return {"ok": True, "device": rec}
            except Exception as exc:
                self._note_cloud_connect_failure(dev_id, exc)
                raise
            finally:
                with self.lock:
                    self.pending_leases.pop(dev_id, None)

        with self.lock:
            if not self.cloud_devices:
                raise RuntimeError("no cloud devices registered")
            candidates = self._pick_cloud_candidate_locked(task_id, android_version=android_version, region=region)
        if not candidates:
            with self.lock:
                cooldown = self._pad_cooldown_summary_locked()
            suffix = ("; padAdb cooldown: " + cooldown) if cooldown else ""
            raise RuntimeError("no available cloud device matching android_version=%r region=%r%s"
                               % (android_version, region, suffix))
        errors = []
        chosen = ""
        for cand in candidates:
            with self.lock:
                try:
                    self._check_lease_conflict_locked(cand, task_id, force=force)
                except RuntimeError:
                    continue
                self.pending_leases[cand] = task_id or "__connect__"
            try:
                with self._device_lock(cand):
                    self._connect_cloud_locked(cand)
                self._note_cloud_connect_success(cand)
                chosen = cand
                break
            except Exception as exc:
                self._note_cloud_connect_failure(cand, exc)
                errors.append("%s: %s" % (cand, exc))
                if self._is_vsphone_auth_failure(exc):
                    break
            finally:
                with self.lock:
                    self.pending_leases.pop(cand, None)
        if not chosen:
            raise RuntimeError("cloud device connect failed: %s" % "; ".join(errors[:3]))
        with self.lock:
            rec = self._sanitize_cloud_record(chosen, self.cloud_devices[chosen])
            return {"ok": True, "device": rec}

    def disconnect_cloud_device(self, req):
        dev_id = (req.get("id") or req.get("device_id") or req.get("pad_code") or "").strip()
        serial = (req.get("serial") or "").strip()
        cleanup_pkg = (req.get("cleanup_package") or "").strip()
        with self.lock:
            if not dev_id and serial:
                dev_id, _ = self._find_cloud_by_serial(serial)
            if not dev_id or dev_id not in self.cloud_devices:
                raise RuntimeError("unknown cloud device %r" % (dev_id or serial,))
            ser = self._cloud_serial(self.cloud_devices[dev_id])
            if ser and self.leases.pop(ser, None) is not None:
                self._save_leases()
        self._teardown_released_serial(ser, dev_id, cleanup_pkg)
        with self.lock:
            rec = self._sanitize_cloud_record(dev_id, self.cloud_devices[dev_id])
            return {"ok": True, "device": rec}

    def remove_cloud_device(self, req):
        dev_id = (req.get("id") or req.get("device_id") or "").strip()
        with self.lock:
            if dev_id not in self.cloud_devices:
                raise RuntimeError("unknown cloud device %r" % (dev_id,))
            ser = self._cloud_serial(self.cloud_devices[dev_id])
            if ser and self.leases.pop(ser, None) is not None:
                self._save_leases()
        self._teardown_released_serial(ser, dev_id)
        with self.lock:
            self.cloud_devices.pop(dev_id, None)
            self._save_cloud_devices()
            return {"ok": True, "removed": dev_id}

    def _start_emulator(self, avd):
        if not self.emulator:
            raise RuntimeError("local Android emulator binary not found on host")
        logf = open(os.path.join(self.data_root, "mobile-device.log"), "a")
        cmd = [self.emulator, "-avd", avd, "-no-window", "-no-audio", "-no-boot-anim",
               "-gpu", "swiftshader_indirect", "-no-snapshot", "-no-metrics"]
        self.log("starting emulator: %s" % " ".join(cmd))
        proc = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
        return proc

    def _resolve_apk_path(self, apk_rel):
        """Resolve a caller-supplied APK path inside the data root (IN-26c).

        The resolved (symlink-free) path must stay under the resolved data
        root; traversal (``../``) and absolute escapes are refused even when
        the target file exists.
        """
        root = os.path.realpath(self.data_root)
        resolved = os.path.realpath(os.path.join(root, apk_rel))
        if os.path.commonpath([resolved, root]) != root:
            raise RuntimeError("APK path escapes data root: %s" % apk_rel)
        return resolved

    def _install_artifact(self, serial, artifact_path):
        low = artifact_path.lower()
        if low.endswith(".xapk") or low.endswith(".apks") or low.endswith(".zip"):
            tmp = tempfile.mkdtemp(prefix="obsidra-xapk-")
            try:
                apk_files = []
                with zipfile.ZipFile(artifact_path, "r") as zf:
                    for info in zf.infolist():
                        if info.is_dir() or not info.filename.lower().endswith(".apk"):
                            continue
                        base = os.path.basename(info.filename)
                        if not base:
                            continue
                        dst = os.path.join(tmp, base)
                        with zf.open(info) as src, open(dst, "wb") as out_f:
                            shutil.copyfileobj(src, out_f)
                        apk_files.append(dst)
                if not apk_files:
                    raise RuntimeError("no .apk files found inside split bundle %s" % artifact_path)
                apk_files.sort(key=lambda p: (0 if os.path.basename(p).lower() == "base.apk" else 1, p))
                self.log("installing %d split APK(s) from %s on %s" % (len(apk_files), artifact_path, serial))
                p = self._run([self.adb, "-s", serial, "install-multiple", "-r", "-t"] + apk_files, timeout=300)
                if p.returncode != 0 and "DEPRECATED_SDK_VERSION" in (p.stdout + p.stderr):
                    p = self._run([self.adb, "-s", serial, "install-multiple", "-r", "-t", "--bypass-low-target-sdk-block"] + apk_files, timeout=300)
                if p.returncode != 0 or "Success" not in (p.stdout + p.stderr):
                    raise RuntimeError("adb install-multiple failed: %s" % ((p.stdout or "") + (p.stderr or "")).strip()[:400])
                return
            finally:
                shutil.rmtree(tmp, ignore_errors=True)

        self.log("installing %s on %s" % (artifact_path, serial))
        if self._is_cloud_serial(serial):
            remote = "/data/local/tmp/obsidra_install.apk"
            push = self._run([self.adb, "-s", serial, "push", artifact_path, remote], timeout=300)
            if push.returncode == 0:
                try:
                    pm = self._run([self.adb, "-s", serial, "shell", "pm", "install", "-r", "-t", remote], timeout=240)
                    if pm.returncode != 0 and "DEPRECATED_SDK_VERSION" in (pm.stdout + pm.stderr):
                        pm = self._run([self.adb, "-s", serial, "shell", "pm", "install", "-r", "-t", "--bypass-low-target-sdk-block", remote], timeout=240)
                    if pm.returncode == 0 and "Success" in (pm.stdout + pm.stderr):
                        return
                finally:
                    self._run([self.adb, "-s", serial, "shell", "rm", "-f", remote], timeout=20)
        p = self._run([self.adb, "-s", serial, "install", "--no-streaming", "-r", "-t", artifact_path], timeout=240)
        if p.returncode != 0 and "DEPRECATED_SDK_VERSION" in (p.stdout + p.stderr):
            p = self._run([self.adb, "-s", serial, "install", "--no-streaming", "-r", "-t", "--bypass-low-target-sdk-block", artifact_path], timeout=240)
        if p.returncode != 0 or "Success" not in (p.stdout + p.stderr):
            raise RuntimeError("adb install failed: %s" % ((p.stdout or "") + (p.stderr or "")).strip()[:400])

    def _apply_proxy_locked(self, serial, proxy, proxy_port=0, proxy_reverse_port=None):
        is_cloud = self._is_cloud_serial(serial)
        port = parse_proxy_port(proxy, proxy_port)
        if not proxy and port == 0:
            self._run([self.adb, "-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0"], timeout=20, check=True)
            if is_cloud:
                self._run([self.adb, "-s", serial, "reverse", "--remove-all"], timeout=15)
            return ":0", ("adb_reverse" if is_cloud else "emulator_loopback")

        if is_cloud:
            if port <= 0:
                port = MOBILE_PROXY_DEVICE_PORT
            reverse_target = parse_proxy_reverse_port(proxy_reverse_port)
            self._run([self.adb, "-s", serial, "reverse", "tcp:%d" % port, "tcp:%d" % reverse_target], timeout=20, check=True)
            val = "127.0.0.1:%d" % port
            self._run([self.adb, "-s", serial, "shell", "settings", "put", "global", "http_proxy", val], timeout=20, check=True)
            return val, "adb_reverse"

        val = proxy.strip() if proxy else ("10.0.2.2:%d" % port)
        self._run([self.adb, "-s", serial, "shell", "settings", "put", "global", "http_proxy", val], timeout=20, check=True)
        return val, "emulator_loopback"

    def setup_proxy(self, req):
        serial = (req.get("serial") or "").strip()
        proxy = (req.get("proxy") or "").strip()
        proxy_port = req.get("proxy_port")
        proxy_reverse_port = req.get("proxy_reverse_port")
        if not serial:
            devices = self._devices()
            if not devices:
                raise RuntimeError("no connected Android device")
            serial = devices[0]
        with self.lock:
            dev_id, _ = self._find_cloud_by_serial(serial)
        lock_key = dev_id or serial
        with self._device_lock(lock_key):
            val, mode = self._apply_proxy_locked(serial, proxy, proxy_port, proxy_reverse_port)
            return {"ok": True, "serial": serial, "http_proxy": val, "proxy_mode": mode}

    def _ensure_ios(self, req):
        if not self.xcrun:
            raise RuntimeError("xcrun not available on this host")
        target = (req.get("avd") or "").strip() or "iPhone"
        p = self._run([self.xcrun, "simctl", "list", "devices", "available", "--json"], timeout=30, check=True)
        data = json.loads(p.stdout)
        chosen_udid = ""
        chosen_state = ""
        for _, devs in (data.get("devices") or {}).items():
            for d in devs:
                if not d.get("isAvailable"):
                    continue
                if d.get("state") == "Booted":
                    chosen_udid = d["udid"]
                    chosen_state = "Booted"
                    break
                if not chosen_udid and target.lower() in (d.get("name") or "").lower():
                    chosen_udid = d["udid"]
                    chosen_state = d.get("state") or ""
            if chosen_state == "Booted":
                break
        if not chosen_udid:
            raise RuntimeError("no available iOS Simulator matching %r" % target)
        if chosen_state != "Booted":
            self._run([self.xcrun, "simctl", "boot", chosen_udid], timeout=60, check=True)
        return {"ok": True, "serial": chosen_udid, "platform": "ios", "package": (req.get("package") or "")}

    def _is_pad_adb_failure(self, exc):
        msg = str(exc).lower()
        return any(m in msg for m in _PAD_ADB_FAILURE_MARKERS)

    def _is_vsphone_auth_failure(self, exc):
        if self._is_vsphone_pad_missing_error(exc):
            return False
        msg = str(exc).lower()
        return any(m in msg for m in _VS_AUTH_FAILURE_MARKERS)

    def _is_vsphone_pad_missing_error(self, exc):
        msg = str(exc).lower()
        return "code=2020" in msg or "instance not found" in msg

    def _drop_stale_cloud_device_locked(self, dev_id, reason):
        dev = self.cloud_devices.get(dev_id)
        if not dev:
            return
        serial = self._cloud_serial(dev)
        leased = (
            dev_id in self.leases
            or any(str(l.get("device_id") or "") == dev_id for l in self.leases.values())
            or (serial and serial in self.leases)
            or self._tunnel_alive(dev_id)
        )
        if leased:
            dev["stale"] = True
            dev["unavailable_reason"] = str(reason)[:200]
            self._save_cloud_devices()
            self.log("cloud device %s is missing at VSPhone (%s); keeping leased/tunnelled record"
                     % (dev_id, str(reason)[:160]))
            return
        self.cloud_devices.pop(dev_id, None)
        self._save_cloud_devices()
        self.log("removed stale cloud device %s: %s" % (dev_id, str(reason)[:160]))

    def _note_cloud_connect_failure(self, dev_id, exc):
        """Count consecutive padAdb failures; cool the pad down at the threshold.

        Only padAdb-shaped failures count: transient SSH/ADB transport errors
        are already retried by the connect loops and must not sideline a pad.
        """
        if not dev_id:
            return
        if self._is_vsphone_pad_missing_error(exc):
            with self.lock:
                self._drop_stale_cloud_device_locked(dev_id, str(exc))
            return
        if self._is_vsphone_auth_failure(exc):
            # Global auth/config failure (e.g. VSPhone code=2017 Login expired,
            # or neither AK/SK nor token configured): cooling down every pad
            # would be misleading and drown out the actionable root cause.
            with self.lock:
                self.vsphone_auth_error = str(exc)[:300]
            return
        if not self._is_pad_adb_failure(exc):
            return
        with self.lock:
            n = self.pad_adb_failures.get(dev_id, 0) + 1
            self.pad_adb_failures[dev_id] = n
            if n >= PAD_ADB_FAILURE_THRESHOLD and not self._pad_in_cooldown_locked(dev_id):
                self.pad_cooldown_until[dev_id] = time.time() + PAD_ADB_COOLDOWN_SECONDS
                self.log("pad %s entered padAdb cooldown after %d consecutive failures (+%ds): %s"
                         % (dev_id, n, PAD_ADB_COOLDOWN_SECONDS, exc))

    def _note_cloud_connect_success(self, dev_id):
        if not dev_id:
            return
        with self.lock:
            self.pad_adb_failures.pop(dev_id, None)
            self.pad_cooldown_until.pop(dev_id, None)
            self.vsphone_auth_error = ""

    def _pad_in_cooldown_locked(self, dev_id, now=None):
        until = self.pad_cooldown_until.get(dev_id)
        if not until:
            return False
        if (now or time.time()) >= until:
            # Expired: eligible again with a clean strike slate.
            self.pad_cooldown_until.pop(dev_id, None)
            self.pad_adb_failures.pop(dev_id, None)
            return False
        return True

    def _pad_cooldown_summary_locked(self, now=None):
        now = now or time.time()
        parts = []
        for dev_id in sorted(self.pad_cooldown_until):
            if self._pad_in_cooldown_locked(dev_id, now):
                parts.append("%s (~%ds left)" % (dev_id, int(self.pad_cooldown_until[dev_id] - now)))
        return ", ".join(parts)

    def _raise_if_pad_cooling_down_locked(self, dev_id):
        if self._pad_in_cooldown_locked(dev_id):
            left = int(self.pad_cooldown_until[dev_id] - time.time())
            raise RuntimeError(
                "cloud device %s is in padAdb cooldown (~%ds left) after repeated VSPhone "
                "permission failures; it will be skipped until then — register fresh "
                "credentials via POST /api/mobile/cloud/register to retry sooner" % (dev_id, max(left, 0)))

    def _pick_cloud_candidate_locked(self, task_id, android_version="", region="", connected=None):
        """Rank unleased (or same-task-leased) cloud devices matching requested capabilities."""
        candidates = []
        if connected is None:
            connected = set(self._devices())
        can_refresh = self._has_vs_refresh_auth()
        for dev_id, dev in sorted(self.cloud_devices.items()):
            if dev.get("stale"):
                continue
            if not match_android_version(dev, android_version):
                continue
            if not match_region(dev, region):
                continue
            if not (dev.get("ssh_host") and dev.get("ssh_key")) and not (can_refresh and (dev.get("pad_code") or "").strip()):
                continue
            pending_owner = self.pending_leases.get(dev_id)
            if pending_owner and (not task_id or not self._lease_owner_matches_task(pending_owner, task_id)):
                continue
            if self._pad_in_cooldown_locked(dev_id):
                continue
            ser = self._cloud_serial(dev)
            lease = self.leases.get(ser) if ser else None
            if not lease:
                for l in self.leases.values():
                    if l.get("device_id") == dev_id:
                        lease = l
                        break
            owner = str(lease.get("task_id") or "") if lease else ""
            if owner and (not task_id or not self._lease_owner_matches_task(owner, task_id)):
                continue
            same_task = bool(owner and task_id and self._lease_owner_matches_task(owner, task_id))
            is_conn = bool(ser and ser in connected and self._tunnel_alive(dev_id))
            has_creds = bool(dev.get("ssh_host") and dev.get("ssh_key"))
            score = (
                0 if same_task else 1,
                0 if is_conn else 1,
                0 if has_creds else 1,
                -int(dev.get("pad_expire_ms") or 0),
                dev_id,
            )
            candidates.append((score, dev_id))
        candidates.sort(key=lambda x: x[0])
        return [c[1] for c in candidates]

    def _run_cloud_op_with_heal(self, dev_id, serial, fn):
        """Run a cloud ADB op; if the SSH/ADB transport drops mid-op, heal tunnel once and retry."""
        try:
            return serial, fn(serial)
        except Exception as exc:
            if not dev_id or not _is_adb_transport_error(exc):
                raise
            self.log("cloud ADB transport error on %s (%s); healing tunnel and retrying once: %s" % (dev_id, serial, exc))
            new_serial, _ = self._connect_cloud_locked(dev_id)
            return new_serial, fn(new_serial)

    def _prepare_and_install_device(self, serial, device_type, chosen_dev_id, meta, req, cloud_errors):
        apk_rel = (req.get("apk") or "").strip()
        package = (req.get("package") or "").strip()
        proxy = (req.get("proxy") or "").strip()
        proxy_port = req.get("proxy_port")
        proxy_reverse_port = req.get("proxy_reverse_port")
        task_id = (req.get("task_id") or "").strip()

        # 4. Wire recording proxy cleanly for cloud (adb reverse) vs local (10.0.2.2)
        device_proxy = ""
        proxy_mode = ""
        eff_port = parse_proxy_port(proxy, proxy_port)
        if proxy or eff_port > 0:
            if device_type == "cloud_real" and chosen_dev_id:
                serial, (device_proxy, proxy_mode) = self._run_cloud_op_with_heal(
                    chosen_dev_id, serial, lambda s: self._apply_proxy_locked(s, proxy, eff_port, proxy_reverse_port))
            else:
                device_proxy, proxy_mode = self._apply_proxy_locked(serial, proxy, eff_port, proxy_reverse_port)

        # 4b. Tamper/cross-task hygiene: purge leftover artifacts in /data/local/tmp
        try:
            self._run([self.adb, "-s", serial, "shell",
                       "rm -rf /data/local/tmp/frida-server /data/local/tmp/frida-server.gz "
                       "/data/local/tmp/obsidra_cacerts /data/local/tmp/obsidra_install.apk "
                       "/data/local/tmp/*.0 2>/dev/null || true"], timeout=15)
        except Exception:
            pass

        # 5. Record & persist lease (0600)
        lease_rec = {
            "task_id": task_id,
            "leased_at": time.time(),
            "lease_seconds": int(req.get("lease_seconds") or self.lease_ttl),
            "device_id": chosen_dev_id,
            "is_cloud": device_type == "cloud_real",
            "proxy_port": eff_port,
            "proxy_reverse_port": parse_proxy_reverse_port(proxy_reverse_port) if device_type == "cloud_real" else 0,
            "package": package,
        }
        with self.lock:
            self.leases[serial] = lease_rec
            self._save_leases()

        # 6. Install APK / verify package (with 1-retry tunnel heal for cloud devices)
        if apk_rel:
            apk = self._resolve_apk_path(apk_rel)
            if not os.path.isfile(apk):
                raise RuntimeError("APK/XAPK not found under data root: %s" % apk)
            if device_type == "cloud_real" and chosen_dev_id:
                serial, _ = self._run_cloud_op_with_heal(
                    chosen_dev_id, serial, lambda s: self._install_artifact(s, apk))
                # If reconnect changed serial/dropped reverse, re-apply proxy & lease key
                if eff_port > 0:
                    device_proxy, proxy_mode = self._apply_proxy_locked(serial, proxy, eff_port, proxy_reverse_port)
            else:
                self._install_artifact(serial, apk)
        installed = True
        if package:
            p = self._run([self.adb, "-s", serial, "shell", "pm", "list", "packages", package], timeout=30)
            if package not in p.stdout:
                if apk_rel:
                    raise RuntimeError("package %s is not installed on %s after apk install" % (package, serial))
                installed = False
        resp = {
            "ok": True,
            "serial": serial,
            "package": package or self._foreground_package(serial),
            "installed": installed,
            "device_type": device_type,
            "device_id": chosen_dev_id,
            "proxy_mode": proxy_mode,
            "device_proxy": device_proxy,
            "proxy_reverse_port": parse_proxy_reverse_port(proxy_reverse_port) if device_type == "cloud_real" else 0,
            "adb_server_socket": self.adb_advertise,
            "meta": meta,
        }
        if cloud_errors and device_type != "cloud_real":
            resp["cloud_fallback_reason"] = "; ".join(cloud_errors)[:400]
        return resp

    def ensure(self, req):
        if (req.get("platform") or "").strip().lower() == "ios":
            with self._device_lock("__ios__"):
                return self._ensure_ios(req)
        # android_stealth_browse needs adb reachable through the published 172.17.0.1:5037,
        # which only works when the daemon binds a wildcard address. Startup repairs this
        # once; a later daemon restart (crash, adb kill-server) silently reverts it to a
        # loopback-only server that nothing re-checks. Verify at use time.
        if not self._adb_listening_all_interfaces():
            self.log("adb server is not listening on all interfaces; restarting it")
            self._ensure_adb_all_interfaces()
        elif not self._adb_responding():
            self.log("adb server is not responding; restarting it")
            self._restart_adb()
        avd = (req.get("avd") or "").strip() or self.avd
        prefer = (req.get("prefer") or "auto").strip().lower()
        if prefer not in ("auto", "cloud", "local"):
            prefer = "auto"
        device_id = (req.get("device_id") or req.get("pad_code") or "").strip()
        android_version = str(req.get("android_version") or "").strip()
        region = (req.get("region") or "").strip()
        task_id = (req.get("task_id") or "").strip()
        force = bool(req.get("force", False))

        self._reap_expired_leases()
        cloud_errors = []

        # 1. Explicit cloud device_id / pad_code (enforces lease ownership to prevent double-booking!)
        if device_id:
            with self.lock:
                if device_id not in self.cloud_devices:
                    raise RuntimeError("unknown cloud device %r" % (device_id,))
                self._check_lease_conflict_locked(device_id, task_id, force=force)
                self._raise_if_pad_cooling_down_locked(device_id)
                self.pending_leases[device_id] = task_id or "__ensure__"
            try:
                with self._device_lock(device_id):
                    serial, meta = self._connect_cloud_locked(device_id)
                    result = self._prepare_and_install_device(serial, "cloud_real", device_id, meta, req, cloud_errors)
                    self._note_cloud_connect_success(device_id)
                    return result
            except Exception as exc:
                self._note_cloud_connect_failure(device_id, exc)
                raise
            finally:
                with self.lock:
                    self.pending_leases.pop(device_id, None)

        # 2. Cloud fleet (capability-matched, concurrent per-device locking, non-blocking /health!)
        if prefer in ("cloud", "auto"):
            connected_now = set(self._devices())
            with self.lock:
                has_cloud = bool(self.cloud_devices)
                cands = self._pick_cloud_candidate_locked(task_id, android_version=android_version, region=region, connected=connected_now) if has_cloud else []
            if prefer == "cloud" and not has_cloud:
                raise RuntimeError("prefer=cloud requested, but no cloud devices are registered in device_agent")
            for cand_id in cands:
                # Atomically reserve candidate so concurrent tasks never pick the same pad
                with self.lock:
                    try:
                        self._check_lease_conflict_locked(cand_id, task_id, force=force)
                    except RuntimeError:
                        continue
                    self.pending_leases[cand_id] = task_id or "__ensure__"
                try:
                    with self._device_lock(cand_id):
                        serial, meta = self._connect_cloud_locked(cand_id)
                        self.log("selected cloud device id=%s serial=%s" % (cand_id, serial))
                        result = self._prepare_and_install_device(serial, "cloud_real", cand_id, meta, req, cloud_errors)
                        self._note_cloud_connect_success(cand_id)
                        return result
                except Exception as exc:
                    self._note_cloud_connect_failure(cand_id, exc)
                    cloud_errors.append("%s: %s" % (cand_id, exc))
                    if self._is_vsphone_auth_failure(exc):
                        break
                finally:
                    with self.lock:
                        self.pending_leases.pop(cand_id, None)
            if prefer == "cloud":
                if not cands and not cloud_errors:
                    with self.lock:
                        cooldown = self._pad_cooldown_summary_locked()
                    suffix = ("; padAdb cooldown: " + cooldown) if cooldown else ""
                    raise RuntimeError("no available cloud device matching android_version=%r region=%r%s" % (android_version, region, suffix))
                raise RuntimeError("cloud device provisioning failed: %s" % "; ".join(cloud_errors[:3]))

        # 3. Local emulator / USB fallback (serialized only on __local__, never blocking cloud or /health)
        with self._device_lock("__local__"):
            devices = [d for d in self._devices() if not self._is_cloud_serial(d)]
            serial = ""
            if devices:
                serial = devices[0]
                self.log("reusing local device %s" % serial)
            else:
                self._start_emulator(avd)
                deadline = time.time() + self.boot_timeout
                while time.time() < deadline:
                    time.sleep(3)
                    devices = [d for d in self._devices() if not self._is_cloud_serial(d)]
                    if devices:
                        serial = devices[0]
                        break
                if not serial:
                    raise RuntimeError("emulator did not appear within %ds" % self.boot_timeout)
            if not self._wait_boot(serial):
                raise RuntimeError("device %s did not finish booting" % serial)
            device_type = "local_emulator" if serial.startswith("emulator-") else "local_usb"
            meta = self._probe_device_meta(serial)
            return self._prepare_and_install_device(serial, device_type, "", meta, req, cloud_errors)

    def health(self):
        # Never hold self.lock across subprocess I/O so /health stays <20ms during 40s APK installs.
        self._reap_expired_leases()
        adb_ok = True
        adb_recovery = "not_needed"
        adb_error = ""
        try:
            devs = self._devices(timeout=HEALTH_ADB_PROBE_TIMEOUT)
        except Exception as exc:
            self.log("health: adb devices failed (%s); restarting adb server" % exc)
            adb_ok = False
            adb_recovery = "attempted"
            adb_error = str(exc)[:240]
            try:
                self._restart_adb(
                    wait_attempts=HEALTH_ADB_RESTART_WAIT_ATTEMPTS,
                    command_timeout=HEALTH_ADB_RESTART_CMD_TIMEOUT,
                    verify_timeout=HEALTH_ADB_RESTART_VERIFY_TIMEOUT,
                )
            except Exception as rexc:
                self.log("health: bounded adb restart failed: %s" % rexc)
            try:
                devs = self._devices(timeout=HEALTH_ADB_RETRY_TIMEOUT)
                adb_ok = True
                adb_recovery = "recovered"
                adb_error = ""
            except Exception as exc2:
                self.log("health: adb devices still failing after restart: %s" % exc2)
                adb_error = str(exc2)[:240]
                adb_recovery = "failed"
                devs = []
        connected = set(devs)
        with self.lock:
            cloud = [self._sanitize_cloud_record(k, v, connected) for k, v in sorted(self.cloud_devices.items())]
            # Sanitized lease ownership so the Obsidra server can enforce
            # task-scoped serial access (mobile_doctor/UI/release) without a
            # second endpoint. Never include credentials or package names.
            leases = [
                {
                    "serial": serial,
                    "task_id": str(lease.get("task_id") or ""),
                    "device_id": str(lease.get("device_id") or ""),
                    "is_cloud": bool(lease.get("is_cloud")),
                }
                for serial, lease in sorted(self.leases.items())
            ]
            auth = self._vsphone_auth_status()
        return {
            "ok": True,
            "service": "obsidra-device-agent",
            # ok stays true for service liveness (HTTP 200), but adb_ok/degraded
            # make a failed adb recovery visible instead of looking like an empty
            # healthy device list.
            "degraded": not adb_ok,
            "adb_ok": adb_ok,
            "adb_recovery": adb_recovery,
            "adb_error": adb_error,
            "adb_server_socket": self.adb_advertise,
            "avd": self.avd,
            "adb_devices": devs,
            "leases": leases,
            "lease_count": len(leases),
            "cloud_devices": cloud,
            "cloud_count": len(cloud),
            "cloud_connected_count": sum(1 for c in cloud if c["connected"]),
            "vsphone_auto_refresh": auth["pad_adb_ready"],
            "vsphone_pad_adb_ready": auth["pad_adb_ready"],
            "vsphone_pad_adb_auth": auth["pad_adb_auth"],
            "vsphone_aksk_configured": auth["aksk_configured"],
            "vsphone_web_token_configured": auth["web_token_configured"],
            "vsphone_login_expired": auth["login_expired"],
            "vsphone_auth_error": auth["auth_error"],
            "ssh_available": bool(self.ssh),
            "emulator_available": bool(self.emulator),
            "ios_simctl": bool(self.xcrun),
            "proxy_relay": self.proxy_relay.status() if self.proxy_relay else {"running": False},
            "proxy_relay_vpn": self.vpn_relay.status() if self.vpn_relay else {"running": False},
        }

    def _foreground_package(self, serial):
        p = self._run([self.adb, "-s", serial, "shell", "dumpsys", "window"], timeout=20)
        for line in p.stdout.splitlines():
            if "mCurrentFocus" in line and "/" in line:
                frag = line.split("Window{", 1)[-1]
                if " " in frag:
                    token = [x for x in frag.split() if "/" in x and "}" in x]
                    if token:
                        return token[0].rstrip("}")
        return ""

    def sms_inbox(self, req):
        """Read the device SIM SMS inbox via `adb shell content query`.

        For numbers already on the device only; fresh numbers belong to the
        grizzly-sms rental flow. The adb argv is a list (never a shell string)
        and the serial is regex-validated first, so no quoting/injection
        surface exists. Inbox only (v1); sent box is intentionally excluded.
        """
        serial = (req.get("serial") or "").strip()
        if not serial or not _SERIAL_RE.match(serial):
            raise ValueError("invalid device serial %r" % (serial,))
        try:
            limit = int(req.get("limit") or 20)
        except (TypeError, ValueError):
            limit = 20
        if limit < 1:
            limit = 20
        if limit > 50:
            limit = 50
        p = self._run(
            [self.adb, "-s", serial, "shell", "content", "query",
             "--uri", "content://sms/inbox",
             "--projection", "address:body:date:type"],
            timeout=30,
        )
        if p.returncode != 0:
            raise RuntimeError("adb SMS inbox query failed for %s: %s" % (
                serial, (p.stderr or p.stdout or "").strip()[:300]))
        return {"ok": True, "serial": serial, "messages": parse_sms_content_query(p.stdout or "", limit)}

    def release(self, req):
        serial = (req.get("serial") or "").strip()
        cleanup_pkg = (req.get("cleanup_package") or "").strip()
        shutdown = bool(req.get("shutdown"))
        close_tunnel = bool(req.get("close_tunnel", shutdown))
        task_id = str(req.get("task_id") or "").strip()
        if not serial:
            return {"ok": True, "kept": "pool"}
        with self.lock:
            dev_id, _ = self._find_cloud_by_serial(serial)
            is_cloud = bool(dev_id or self._is_cloud_serial(serial))
            # A task-scoped release must never tear down a lease owned by
            # another task. Legacy callers without task_id keep their
            # operator-level behavior; /release from task tools always sends
            # task_id now.
            lease = self.leases.get(serial)
            if lease is None and dev_id:
                for l in self.leases.values():
                    if l.get("device_id") == dev_id:
                        lease = l
                        break
            owner = str(lease.get("task_id") or "") if lease else ""
            pending_owner = str(self.pending_leases.get(dev_id) or "") if dev_id else ""
            if task_id and owner and not self._lease_owner_matches_task(owner, task_id):
                raise RuntimeError(
                    "serial %s is leased by another task; refusing release for task %s"
                    % (serial, task_id))
            if task_id and not owner and pending_owner and not self._lease_owner_matches_task(pending_owner, task_id):
                raise RuntimeError(
                    "serial %s is being provisioned for another task; refusing release for task %s"
                    % (serial, task_id))
        lock_key = dev_id if dev_id else (serial if is_cloud else "__local__")
        with self._device_lock(lock_key):
            if is_cloud:
                if serial in self._devices():
                    self._cleanup_cloud_device_locked(serial, cleanup_pkg)
                with self.lock:
                    if self.leases.pop(serial, None) is not None:
                        self._save_leases()
                tunnel_closed = False
                if close_tunnel and dev_id:
                    self._run([self.adb, "disconnect", serial], timeout=10)
                    with self.lock:
                        self._stop_tunnel_locked(dev_id)
                    tunnel_closed = True
                return {
                    "ok": True,
                    "released": serial,
                    "device_type": "cloud_real",
                    "device_id": dev_id or "",
                    "tunnel_closed": tunnel_closed,
                }
            with self.lock:
                if self.leases.pop(serial, None) is not None:
                    self._save_leases()
            if shutdown:
                try:
                    self._run([self.adb, "-s", serial, "shell", "settings", "put", "global", "http_proxy", ":0"], timeout=10)
                except Exception:
                    pass
                self._run([self.adb, "-s", serial, "emu", "kill"], timeout=30)
                return {"ok": True, "stopped": serial, "device_type": "local_emulator"}
            return {"ok": True, "kept": serial, "device_type": "local_emulator"}


TOKEN = None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("device-agent: " + (fmt % args) + "\n")

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if status >= 400:
            # Never leave an error response on a keep-alive connection: the client
            # may have sent a body we did not read, which would otherwise be parsed
            # as the next request line ("400 Bad request syntax '{...}'").
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def _allowed(self):
        # IN-1: fail closed. main() refuses to start without a >=32B token;
        # this guard stays closed even if TOKEN is somehow unset.
        return _token_allowed(self.headers.get("X-Obsidra-Device-Token", ""), TOKEN)

    def do_GET(self):
        if self.path == "/health":
            if not self._allowed():
                # Unauthenticated liveness only: no device/cloud inventory.
                return self._send(200, {"ok": True, "service": "obsidra-device-agent"})
            return self._send(200, PROVISIONER.health())
        if self.path == "/cloud/devices":
            if not self._allowed():
                return self._send(401, {"ok": False, "error": "unauthorized"})
            return self._send(200, PROVISIONER.list_cloud_devices())
        return self._send(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        # Drain the declared body BEFORE auth. Reading only after the token check
        # left the body in the keep-alive stream when auth failed, so the next
        # request line began with the leftover JSON (400/501 desync).
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        raw = b""
        if n > 0:
            try:
                raw = self.rfile.read(n)
            except Exception:
                raw = b""
        if not self._allowed():
            return self._send(401, {"ok": False, "error": "unauthorized"})
        try:
            req = json.loads(raw or b"{}")
        except Exception as exc:
            return self._send(400, {"ok": False, "error": "bad json: %s" % exc})
        try:
            if self.path == "/ensure":
                return self._send(200, PROVISIONER.ensure(req))
            if self.path == "/setup-proxy":
                return self._send(200, PROVISIONER.setup_proxy(req))
            if self.path == "/release":
                return self._send(200, PROVISIONER.release(req))
            if self.path == "/cloud/register":
                return self._send(200, PROVISIONER.register_cloud_device(req))
            if self.path == "/cloud/connect":
                return self._send(200, PROVISIONER.connect_cloud_device(req))
            if self.path == "/cloud/disconnect":
                return self._send(200, PROVISIONER.disconnect_cloud_device(req))
            if self.path == "/cloud/remove":
                return self._send(200, PROVISIONER.remove_cloud_device(req))
            if self.path == "/cloud/vsphone/sync":
                return self._send(200, PROVISIONER.sync_vsphone_fleet(req))
            if self.path == "/cloud/rtc-token":
                return self._send(200, PROVISIONER.get_cloud_rtc_token(req))
            if self.path == "/cloud/lease/release":
                return self._send(200, PROVISIONER.release_leases_by_task(req))
            if self.path == "/sms/inbox":
                return self._send(200, PROVISIONER.sms_inbox(req))
            return self._send(404, {"ok": False, "error": "not found"})
        except ValueError as exc:
            return self._send(400, {"ok": False, "error": str(exc)[:800]})
        except Exception as exc:
            return self._send(500, {"ok": False, "error": str(exc)[:800]})


PROVISIONER = None


def _build_arg_parser():
    ap = argparse.ArgumentParser()
    # IN-1: loopback by default — the server reaches the agent via the host
    # gateway explicitly when it needs to (:8799 published/host-networked);
    # binding 0.0.0.0 silently exposed every POST to the LAN.
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8799)
    ap.add_argument("--data-root", required=True, help="shared Obsidra data dir (host path); APK paths are relative to it")
    ap.add_argument("--avd", default="mobile-mcp-pixel")
    ap.add_argument("--boot-timeout", type=int, default=300)
    ap.add_argument("--token", default=os.environ.get("OBSIDRA_DEVICE_TOKEN", ""))
    ap.add_argument("--adb-advertise", default=os.environ.get("OBSIDRA_ADB_ADVERTISE", ""),
                    help="adb server endpoint advertised to clients (host:port or tcp:host:port; default tcp:host.docker.internal:5037)")
    return ap


def main():
    global TOKEN, PROVISIONER
    ap = _build_arg_parser()
    args = ap.parse_args()
    # IN-1: refuse to start without a real token. With an empty token every
    # POST (/ensure APK install, /cloud/register overwriting the VSPhone
    # token, /cloud/rtc-token minting tokens) was allowed to anyone who
    # could reach the port. ap.error exits nonzero with this message.
    if len((args.token or "").encode()) < MIN_TOKEN_LEN:
        ap.error("a --token (or OBSIDRA_DEVICE_TOKEN) of at least %d bytes is required; refusing to start unauthenticated" % MIN_TOKEN_LEN)
    TOKEN = args.token or None
    os.makedirs(os.path.join(os.path.abspath(args.data_root), "mobile"), exist_ok=True)
    PROVISIONER = Provisioner(args.data_root, args.avd, args.boot_timeout,
                              lambda m: sys.stderr.write("device-agent: " + m + "\n"),
                              adb_advertise=args.adb_advertise)
    # Start the adb-reverse target relay (container loopback -> host-published
    # Obsidra recorder) before serving; disable with OBSIDRA_MOBILE_PROXY_RELAY=0.
    if (os.environ.get("OBSIDRA_MOBILE_PROXY_RELAY") or "1").strip() not in ("0", "false", "off"):
        listen_host, listen_port, up_host, up_port = proxy_relay_config()
        PROVISIONER.proxy_relay = ProxyRelay(listen_host, listen_port, up_host, up_port,
                                             lambda m: sys.stderr.write("device-agent: " + m + "\n"))
        PROVISIONER.proxy_relay.start()
    # Second relay for the companion's VPN capture channel (9090 by default).
    if (os.environ.get("OBSIDRA_MOBILE_VPN_RELAY") or "1").strip() not in ("0", "false", "off"):
        listen_host, listen_port, up_host, up_port = vpn_relay_config()
        PROVISIONER.vpn_relay = ProxyRelay(listen_host, listen_port, up_host, up_port,
                                           lambda m: sys.stderr.write("device-agent: " + m + "\n"))
        PROVISIONER.vpn_relay.start()
    atexit.register(PROVISIONER.shutdown_all_tunnels)
    if PROVISIONER.proxy_relay is not None:
        atexit.register(PROVISIONER.proxy_relay.stop)
    if PROVISIONER.vpn_relay is not None:
        atexit.register(PROVISIONER.vpn_relay.stop)

    def _handle_sig(signum, _frame):
        PROVISIONER.shutdown_all_tunnels()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    sys.stderr.write("device-agent: listening on %s:%d (avd=%s data=%s cloud=%d)\n" % (
        args.host, args.port, args.avd, args.data_root, len(PROVISIONER.cloud_devices)))
    srv.serve_forever()


if __name__ == "__main__":
    main()
