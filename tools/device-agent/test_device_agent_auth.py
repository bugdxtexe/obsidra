"""IN-1/IN-2/IN-26c: device-agent must fail closed.

Run: python3 -m unittest test_device_agent_auth -v   (from this directory)
"""
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import device_agent


LONG_TOKEN = "t" * 40


class TestTokenGate(unittest.TestCase):
    def test_parser_defaults_to_loopback(self):
        # _build_arg_parser is the seam main() uses; default host must be loopback.
        parser = device_agent._build_arg_parser()
        args = parser.parse_args(["--data-root", "/tmp/da"])
        self.assertEqual(args.host, "127.0.0.1")

    def test_allowed_fails_closed_without_token(self):
        h = object.__new__(device_agent.Handler)
        h.headers = {"X-Obsidra-Device-Token": "anything"}
        old = device_agent.TOKEN
        device_agent.TOKEN = None
        try:
            self.assertFalse(h._allowed(), "no configured token must fail closed, not allow all")
        finally:
            device_agent.TOKEN = old

    def test_allowed_uses_constant_time_compare(self):
        h = object.__new__(device_agent.Handler)
        old = device_agent.TOKEN
        device_agent.TOKEN = LONG_TOKEN
        try:
            h.headers = {"X-Obsidra-Device-Token": LONG_TOKEN}
            self.assertTrue(h._allowed())
            h.headers = {"X-Obsidra-Device-Token": "wrong"}
            self.assertFalse(h._allowed())
            h.headers = {}
            self.assertFalse(h._allowed())
        finally:
            device_agent.TOKEN = old

    def test_health_minimal_when_unauthenticated(self):
        h = object.__new__(device_agent.Handler)
        h.headers = {}
        h.path = "/health"
        sent = []
        h._send = lambda status, payload: sent.append((status, payload))
        old_tok, old_prov = device_agent.TOKEN, device_agent.PROVISIONER
        device_agent.TOKEN = LONG_TOKEN
        device_agent.PROVISIONER = None  # full health would explode if called
        try:
            h.do_GET()
        finally:
            device_agent.TOKEN, device_agent.PROVISIONER = old_tok, old_prov
        self.assertEqual(sent[0][0], 200)
        payload = sent[0][1]
        self.assertEqual(set(payload), {"ok", "service"},
                         "unauthenticated /health must be minimal, got %r" % (payload,))


class TestRefuseEmptyOrShortToken(unittest.TestCase):
    def _run_agent(self, extra_env):
        env = dict(os.environ)
        env.pop("OBSIDRA_DEVICE_TOKEN", None)
        env.update(extra_env)
        with tempfile.TemporaryDirectory() as td:
            return subprocess.run(
                [sys.executable, device_agent.__file__, "--data-root", td],
                capture_output=True, text=True, timeout=10, env=env)

    def test_start_refused_without_token(self):
        r = self._run_agent({})
        self.assertNotEqual(r.returncode, 0, "agent must exit nonzero without a token")
        self.assertIn("token", (r.stderr + r.stdout).lower())

    def test_start_refused_with_short_token(self):
        r = self._run_agent({"OBSIDRA_DEVICE_TOKEN": "short"})
        self.assertNotEqual(r.returncode, 0, "agent must exit nonzero with a <32B token")
        self.assertIn("token", (r.stderr + r.stdout).lower())


class TestCloudReRegisterDropsKey(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _prov(self):
        with patch.object(device_agent, "find_tool", side_effect=lambda n, *a, **kw: "/usr/bin/" + n):
            p = device_agent.Provisioner(self.tmp.name, "test-avd", 5, lambda m: None, start_adb=False)
            p.vs_cli = ""

            class _Done:
                stdout = ""
                stderr = ""
                returncode = 0
            p._run = lambda *a, **kw: _Done()  # endpoint-change path disconnects adb
            return p

    def test_host_change_drops_stored_key_unless_resubmitted(self):
        p = self._prov()
        p.register_cloud_device({
            "id": "pad-1",
            "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 46101:localhost:1 -Nf",
            "ssh_key": "KEY-ORIGINAL",
        })
        # Same host/port, no key resubmitted: stored key retained.
        p.register_cloud_device({
            "id": "pad-1",
            "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 46101:localhost:1 -Nf",
        })
        self.assertEqual(p.cloud_devices["pad-1"]["ssh_key"], "KEY-ORIGINAL")

        # Changed SSH host, no key resubmitted: old password must NOT travel.
        res = p.register_cloud_device({
            "id": "pad-1",
            "ssh_command": "ssh s@9.9.9.9 -p 1824 -L 46101:localhost:1 -Nf",
        })
        self.assertEqual(p.cloud_devices["pad-1"]["ssh_key"], "",
                         "stored ssh_key must be dropped on ssh_host change")
        self.assertFalse(res["device"]["key_set"])

        # Explicitly resubmitted key for the new host is kept...
        p.register_cloud_device({
            "id": "pad-1",
            "ssh_command": "ssh s@9.9.9.9 -p 1824 -L 46101:localhost:1 -Nf",
            "ssh_key": "KEY-NEW-HOST",
        })
        self.assertEqual(p.cloud_devices["pad-1"]["ssh_key"], "KEY-NEW-HOST")

        # ...and a changed SSH port without resubmission drops it again.
        p.register_cloud_device({
            "id": "pad-1",
            "ssh_command": "ssh s@9.9.9.9 -p 2222 -L 46101:localhost:1 -Nf",
        })
        self.assertEqual(p.cloud_devices["pad-1"]["ssh_key"], "",
                         "stored ssh_key must be dropped on ssh_port change")

    def test_apk_path_containment(self):
        p = self._prov()
        inside = os.path.join(self.tmp.name, "mobile", "app.apk")
        os.makedirs(os.path.dirname(inside))
        open(inside, "wb").write(b"PK")
        # Legit relative path resolves inside the data root.
        self.assertEqual(p._resolve_apk_path("mobile/app.apk"), os.path.realpath(inside))
        # Traversal and absolute escapes are refused even though files exist there.
        outside_dir = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(outside_dir, ignore_errors=True))
        outside = os.path.join(outside_dir, "evil.apk")
        open(outside, "wb").write(b"PK")
        for bad in ("../evil.apk", "../../etc/passwd.apk", outside):
            with self.assertRaises(RuntimeError, msg=bad):
                p._resolve_apk_path(bad)


if __name__ == "__main__":
    unittest.main()
