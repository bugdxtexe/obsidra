import json
import os
import socket
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

import device_agent


class FakeCompleted:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


class TestDeviceAgentCloud(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _make_prov(self):
        with patch.object(device_agent, "find_tool", side_effect=lambda name, *a, **kw: "/usr/bin/" + name):
            p = device_agent.Provisioner(self.tmp.name, "test-avd", 5, lambda m: None, start_adb=False)
            p.vs_cli = ""
            return p

    def test_parse_ssh_command_vsphone_and_rejection(self):
        cmd = "ssh -oStrictHostKeyChecking=accept-new s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf adb connect localhost:63831"
        got = device_agent.parse_ssh_command(cmd)
        self.assertEqual(got["ssh_user"], "s")
        self.assertEqual(got["ssh_host"], "129.227.134.130")
        self.assertEqual(got["ssh_port"], 1824)
        self.assertEqual(got["local_port"], 63831)
        self.assertEqual(got["remote_target"], "localhost:1")

        # Reject shell-injection / invalid hostnames
        with self.assertRaises(ValueError):
            device_agent.parse_ssh_command("ssh s@1.2.3.4;id -p 1824 -L 63831:localhost:1")
        with self.assertRaises(ValueError):
            device_agent.parse_ssh_command("ssh s@1.2.3.4 -p 1824 -L 80:localhost:1")

    def test_get_cloud_rtc_token_uses_v2_fallback_without_vs_cli(self):
        p = self._make_prov()
        p.vsphone_account = {
            "token": "web-token",
            "user_id": "59334283",
            "access_key": "AK_TEST",
            "secret_key": "SK_TEST",
        }
        payload = {"code": 200, "msg": "success", "data": {"token": "RTC_TOKEN_TEST"}}
        resp = MagicMock()
        resp.read.return_value = json.dumps(payload).encode()
        resp.__enter__.return_value = resp
        with patch("urllib.request.urlopen", return_value=resp) as uo:
            out = p.get_cloud_rtc_token({"pad_code": "ACP67P852EE8ZZUO"})
        self.assertTrue(out["ok"])
        self.assertEqual(out["token"], "RTC_TOKEN_TEST")
        self.assertEqual(out["pad_code"], "ACP67P852EE8ZZUO")
        self.assertEqual(out["user_id"], "59334283")
        req = uo.call_args[0][0]
        self.assertEqual(req.full_url, "https://api.vsphone.com/vsphone/api/padApi/stsTokenByPadCode")
        self.assertEqual(req.data, b'{"padCode":"ACP67P852EE8ZZUO"}')
        self.assertEqual(req.get_header("X-access-key"), "AK_TEST")
        ts = req.get_header("X-timestamp")
        sign = req.get_header("X-sign")
        expected = __import__("hashlib").sha256(
            ("SK_TEST" + ts + "/vsphone/api/padApi/stsTokenByPadCode" + req.data.decode()).encode()
        ).hexdigest()
        self.assertEqual(sign, expected)

    def test_get_cloud_rtc_token_without_cli_or_credentials_fails_clearly(self):
        p = self._make_prov()
        p.vsphone_account = {"token": "web-token", "user_id": "1"}
        with self.assertRaises(RuntimeError) as exc:
            p.get_cloud_rtc_token({"pad_code": "ACP67P852EE8ZZUO"})
        self.assertIn("vs CLI", str(exc.exception))
        self.assertIn("access_key", str(exc.exception))

    def test_get_cloud_rtc_token_falls_back_when_cli_succeeds_empty(self):
        p = self._make_prov()
        p.vs_cli = "/usr/bin/vs"
        p.vsphone_account = {
            "token": "web-token",
            "user_id": "59334283",
            "access_key": "AK_TEST",
            "secret_key": "SK_TEST",
        }
        p._vs_cli_json = MagicMock(return_value={"status": "succeeded", "data": []})
        payload = {"code": 200, "msg": "success", "data": {"token": "RTC_FROM_V2"}}
        resp = MagicMock()
        resp.read.return_value = json.dumps(payload).encode()
        resp.__enter__.return_value = resp
        with patch("urllib.request.urlopen", return_value=resp) as uo:
            out = p.get_cloud_rtc_token({"pad_code": "ACP67P852EE8ZZUO"})
        self.assertTrue(out["ok"])
        self.assertEqual(out["token"], "RTC_FROM_V2")
        p._vs_cli_json.assert_called_once()
        uo.assert_called_once()

    def test_vsphone_account_load_tightens_mode_0600(self):
        p = self._make_prov()
        with open(p.vsphone_acct_path, "w", encoding="utf-8") as f:
            json.dump({"token": "T", "user_id": "1", "access_key": "AK", "secret_key": "SK"}, f)
        os.chmod(p.vsphone_acct_path, 0o644)
        p.vsphone_account = {}
        p._load_vsphone_account()
        self.assertEqual(stat.S_IMODE(os.stat(p.vsphone_acct_path).st_mode), 0o600)
        self.assertEqual(p.vsphone_account.get("access_key"), "AK")

    def test_register_hides_key_and_enforces_0600(self):
        p = self._make_prov()
        secret = "SUPER_SECRET_SSH_CONNECTION_KEY=="
        res = p.register_cloud_device({
            "id": "vsphone-hk1",
            "pad_code": "ATP5CJ511QD2Q1KJ",
            "ssh_command": "ssh -oStrictHostKeyChecking=accept-new s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf",
            "ssh_key": secret,
        })
        self.assertTrue(res["ok"])
        self.assertTrue(res["device"]["key_set"])
        self.assertNotIn("ssh_key", res["device"])
        self.assertNotIn(secret, str(res))

        # File permissions must be 0600
        mode = stat.S_IMODE(os.stat(p.cloud_state_path).st_mode)
        self.assertEqual(mode, 0o600)
        # Askpass helper must be 0700 and contain no embedded secret
        ask_mode = stat.S_IMODE(os.stat(p.askpass_path).st_mode)
        self.assertEqual(ask_mode, 0o700)
        with open(p.askpass_path) as f:
            self.assertNotIn(secret, f.read())

        # Health must never leak key
        with patch.object(p, "_devices", return_value=[]):
            h = p.health()
        self.assertEqual(h["cloud_count"], 1)
        self.assertNotIn(secret, str(h))

    def test_ensure_cloud_uses_adb_reverse_and_lease_isolation(self):
        p = self._make_prov()
        p.register_cloud_device({
            "id": "vs-1",
            "ssh_command": "ssh s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf",
            "ssh_key": "KEY1",
        })
        adb_calls = []

        def fake_run(args, timeout=120, check=False):
            adb_calls.append(args)
            return FakeCompleted("Success\n" if "install" in args else "package:com.paylite.uat\n")

        with patch.object(p, "_connect_cloud_locked", return_value=("localhost:63831", {"abi": "arm64-v8a", "android_version": "16", "model": "PKR110", "rooted": False})), \
             patch.object(p, "_devices", return_value=["localhost:63831", "emulator-5554"]), \
             patch.object(p, "_booted", return_value=True), \
             patch.object(p, "_run", side_effect=fake_run):
            out = p.ensure({"package": "com.paylite.uat", "proxy": "10.0.2.2:8788", "task_id": "2533", "prefer": "auto"})

        self.assertTrue(out["ok"])
        self.assertEqual(out["serial"], "localhost:63831")
        self.assertEqual(out["device_type"], "cloud_real")
        self.assertEqual(out["proxy_mode"], "adb_reverse")
        self.assertEqual(out["device_proxy"], "127.0.0.1:8788")
        self.assertEqual(out["proxy_reverse_port"], 9088)
        self.assertTrue(any(c[-3:] == ["reverse", "tcp:8788", "tcp:9088"] for c in adb_calls))
        self.assertTrue(any(c[-3:] == ["global", "http_proxy", "127.0.0.1:8788"] for c in adb_calls))

        # A second task in auto mode must NOT steal the leased cloud phone; it falls back to local emulator-5554
        adb_calls.clear()
        with patch.object(p, "_devices", return_value=["localhost:63831", "emulator-5554"]), \
             patch.object(p, "_booted", return_value=True), \
             patch.object(p, "_probe_device_meta", return_value={"abi": "arm64-v8a", "is_emulator": True}), \
             patch.object(p, "_run", side_effect=fake_run):
            out2 = p.ensure({"package": "com.other.app", "proxy": "10.0.2.2:8788", "task_id": "2534", "prefer": "auto"})
        self.assertEqual(out2["serial"], "emulator-5554")
        self.assertEqual(out2["device_type"], "local_emulator")
        self.assertEqual(out2["proxy_mode"], "emulator_loopback")
        self.assertEqual(out2["device_proxy"], "10.0.2.2:8788")

    def test_cloud_proxy_reverse_uses_explicit_or_env_host_port(self):
        self.assertEqual(device_agent.parse_proxy_reverse_port(9123), 9123)
        with patch.dict(os.environ, {"OBSIDRA_MOBILE_PROXY_HOST_PORT": "9200"}):
            self.assertEqual(device_agent.parse_proxy_reverse_port(None), 9200)
            self.assertEqual(device_agent.parse_proxy_reverse_port(9123), 9123)
        with patch.dict(os.environ, {"OBSIDRA_MOBILE_PROXY_HOST_PORT": "not-a-port"}):
            self.assertEqual(device_agent.parse_proxy_reverse_port(None), 9088)

        p = self._make_prov()
        p.register_cloud_device({
            "id": "vs-1",
            "ssh_command": "ssh s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf",
            "ssh_key": "KEY1",
        })
        adb_calls = []

        def fake_run(args, timeout=120, check=False):
            adb_calls.append(args)
            return FakeCompleted("Success\n" if "install" in args else "package:com.paylite.uat\n")

        with patch.object(p, "_connect_cloud_locked", return_value=("localhost:63831", {"abi": "arm64-v8a", "android_version": "16", "model": "PKR110", "rooted": False})), \
             patch.object(p, "_devices", return_value=["localhost:63831"]), \
             patch.object(p, "_booted", return_value=True), \
             patch.object(p, "_run", side_effect=fake_run):
            out = p.ensure({"package": "com.paylite.uat", "proxy": "10.0.2.2:8788", "proxy_port": 8788,
                            "proxy_reverse_port": 9123, "task_id": "2533", "prefer": "auto"})
        self.assertTrue(out["ok"])
        self.assertEqual(out["proxy_reverse_port"], 9123)
        self.assertTrue(any(c[-3:] == ["reverse", "tcp:8788", "tcp:9123"] for c in adb_calls))

    def test_proxy_relay_config_and_tcp_forwarding(self):
        with patch.dict(os.environ, {"OBSIDRA_MOBILE_PROXY_UPSTREAM": "10.0.0.5:9999",
                                     "OBSIDRA_MOBILE_PROXY_RELAY_PORT": "9011"}, clear=False):
            self.assertEqual(device_agent.proxy_relay_config(), ("127.0.0.1", 9011, "10.0.0.5", 9999))
        with patch.dict(os.environ, {"OBSIDRA_MOBILE_VPN_UPSTREAM": "10.0.0.6:9091",
                                     "OBSIDRA_MOBILE_VPN_RELAY_PORT": "9092"}, clear=False):
            self.assertEqual(device_agent.vpn_relay_config(), ("127.0.0.1", 9092, "10.0.0.6", 9091))
        with patch.dict(os.environ, {"OBSIDRA_MOBILE_VPN_UPSTREAM": "",
                                     "OBSIDRA_MOBILE_VPN_RELAY_PORT": "",
                                     "OBSIDRA_MOBILE_VPN_HOST_PORT": ""}, clear=False):
            self.assertEqual(device_agent.vpn_relay_config()[0], "127.0.0.1")
            self.assertEqual(device_agent.vpn_relay_config()[1], device_agent.DEFAULT_VPN_RELAY_PORT)

        # In-process echo server stands in for the Obsidra recorder.
        echo = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo.bind(("127.0.0.1", 0))
        echo.listen(5)
        echo_port = echo.getsockname()[1]
        stop = threading.Event()

        def echo_loop():
            while not stop.is_set():
                try:
                    conn, _ = echo.accept()
                except OSError:
                    return
                data = conn.recv(4096)
                if data:
                    conn.sendall(b"echo:" + data)
                conn.close()

        threading.Thread(target=echo_loop, daemon=True).start()
        relay = device_agent.ProxyRelay("127.0.0.1", 0, "127.0.0.1", echo_port)
        self.assertTrue(relay.start())
        self.assertTrue(relay.running)
        try:
            c = socket.create_connection(("127.0.0.1", relay.listen_port), timeout=5)
            c.sendall(b"proxy-path-ok")
            self.assertEqual(c.recv(64), b"echo:proxy-path-ok")
            c.close()
        finally:
            relay.stop()
            stop.set()
            echo.close()
        self.assertFalse(relay.running)

    def test_release_cloud_is_non_destructive(self):
        p = self._make_prov()
        p.register_cloud_device({
            "id": "vs-1",
            "ssh_command": "ssh s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf",
            "ssh_key": "KEY1",
        })
        fake_proc = MagicMock()
        fake_proc.poll.return_value = None
        p.cloud_procs["vs-1"] = fake_proc
        p.leases["localhost:63831"] = {"task_id": "2533", "is_cloud": True}

        adb_calls = []
        with patch.object(p, "_devices", return_value=["localhost:63831"]), \
             patch.object(p, "_run", side_effect=lambda args, **kw: (adb_calls.append(args), FakeCompleted())[1]):
            res = p.release({"serial": "localhost:63831", "shutdown": True})

        self.assertTrue(res["ok"])
        self.assertEqual(res["device_type"], "cloud_real")
        self.assertTrue(res["tunnel_closed"])
        # Must NEVER call `emu kill` on a cloud device
        self.assertFalse(any("emu" in c and "kill" in c for c in adb_calls))
        # Must clear proxy, remove reverse & forward, use pkill -x (never -f), disconnect adb, and terminate ssh
        self.assertTrue(any(c[-3:] == ["global", "http_proxy", ":0"] for c in adb_calls))
        self.assertTrue(any(c[-2:] == ["reverse", "--remove-all"] for c in adb_calls))
        self.assertTrue(any(c[-2:] == ["forward", "--remove-all"] for c in adb_calls))
        self.assertTrue(any("pkill -x frida-server" in " ".join(c) for c in adb_calls))
        self.assertFalse(any("pkill -f frida-server" in " ".join(c) for c in adb_calls))
        self.assertTrue(any(c[-2:] == ["disconnect", "localhost:63831"] for c in adb_calls))
        fake_proc.terminate.assert_called_once()
        # Cloud device remains registered for future re-use
        self.assertIn("vs-1", p.cloud_devices)
        self.assertNotIn("localhost:63831", p.leases)

    def test_release_refuses_another_tasks_lease(self):
        p = self._make_prov()
        serial = "emulator-5554"
        p.leases[serial] = {"task_id": "2533", "leased_at": time.time(), "lease_seconds": 7200}
        with self.assertRaises(RuntimeError) as ctx:
            p.release({"serial": serial, "task_id": "9999", "shutdown": True})
        self.assertIn("another task", str(ctx.exception))
        self.assertIn(serial, p.leases, "cross-task release must not free the lease")

    def test_release_allows_own_task_and_stealth_owner(self):
        p = self._make_prov()
        serial = "emulator-5554"
        p.leases[serial] = {"task_id": "stealth-2533-abc123", "leased_at": time.time(), "lease_seconds": 7200}
        with patch.object(p, "_devices", return_value=[]), patch.object(p, "_run", return_value=FakeCompleted()):
            res = p.release({"serial": serial, "task_id": "2533", "shutdown": True})
        self.assertTrue(res["ok"])
        self.assertNotIn(serial, p.leases)

    def test_health_exposes_only_sanitized_lease_ownership(self):
        p = self._make_prov()
        serial = "emulator-5554"
        p.leases[serial] = {
            "task_id": "2533", "leased_at": time.time(), "lease_seconds": 7200,
            "package": "com.secret.app", "proxy_port": 8788,
        }
        with patch.object(p, "_devices", return_value=[serial]):
            h = p.health()
        self.assertEqual(h["lease_count"], 1)
        lease = h["leases"][0]
        self.assertEqual(lease["serial"], serial)
        self.assertEqual(lease["task_id"], "2533")
        self.assertNotIn("package", lease)
        self.assertNotIn("com.secret.app", str(h))

    def test_health_advertises_the_adb_server_endpoint_it_uses(self):
        # The adb server that owns the cloud-device SSH tunnels is the one inside
        # the device-agent. Clients (Obsidra's adb commands, the mobile MCP server)
        # must be told which endpoint that is instead of assuming the host's adb.
        p = self._make_prov()
        with patch.object(p, "_devices", return_value=[]):
            h = p.health()
        self.assertEqual(h.get("adb_server_socket"), "tcp:host.docker.internal:5037")

        with patch.object(device_agent, "find_tool", side_effect=lambda name, *a, **kw: "/usr/bin/" + name):
            p2 = device_agent.Provisioner(self.tmp.name, "test-avd", 5, lambda m: None, start_adb=False,
                                          adb_advertise="host.docker.internal:15037")
        with patch.object(p2, "_devices", return_value=[]):
            h2 = p2.health()
        self.assertEqual(h2.get("adb_server_socket"), "tcp:host.docker.internal:15037")

    def test_ensure_response_carries_the_adb_server_endpoint(self):
        p = self._make_prov()
        with patch.object(device_agent, "find_tool", side_effect=lambda name, *a, **kw: "/usr/bin/" + name):
            p = device_agent.Provisioner(self.tmp.name, "test-avd", 5, lambda m: None, start_adb=False,
                                         adb_advertise="tcp:host.docker.internal:15037")
        with patch.object(p, "_devices", return_value=["emulator-5554"]), \
             patch.object(p, "_booted", return_value=True), \
             patch.object(p, "_probe_device_meta", return_value={"abi": "arm64-v8a", "is_emulator": True}), \
             patch.object(p, "_run", return_value=FakeCompleted("package:com.example\n")):
            out = p.ensure({"package": "com.example", "task_id": "1", "prefer": "local"})
        self.assertTrue(out["ok"])
        self.assertEqual(out.get("adb_server_socket"), "tcp:host.docker.internal:15037")

    def test_vsphone_fleet_sync_and_capability_matching(self):
        p = self._make_prov()
        secret_tok = "SECRET_VS_TOKEN_NEVER_ECHO"
        fake_list = {
            "code": 200,
            "data": [{
                "userPads": [
                    {"padCode": "PAD_HK_16", "configName": "VIP", "androidVersion": "16", "armCountryMsg": "Hong Kong", "countryCode": "HK", "signExpirationTimeTamp": 1811000000000},
                    {"padCode": "PAD_VN_10", "configName": "VIP", "androidVersion": "10", "armCountryMsg": "Vietnam", "countryCode": "VN", "signExpirationTimeTamp": 1802000000000},
                    {"padCode": "PAD_KR_12", "configName": "SVIP", "androidVersion": "12", "armCountryMsg": "South Korea", "countryCode": "KR", "signExpirationTimeTamp": 1805000000000},
                ]
            }]
        }
        with patch.object(p, "_vsphone_api_call", return_value=fake_list), \
             patch.object(p, "_devices", return_value=[]):
            res = p.sync_vsphone_fleet({"token": secret_tok, "user_id": "59334283"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["synced_count"], 3)
        self.assertNotIn(secret_tok, str(res))
        self.assertEqual(stat.S_IMODE(os.stat(p.vsphone_acct_path).st_mode), 0o600)

        with patch.object(p, "_devices", return_value=[]):
            self.assertEqual(p._pick_cloud_candidate_locked("t1", android_version="16", region="HK"), ["PAD_HK_16"])
            self.assertEqual(p._pick_cloud_candidate_locked("t1", region="KR"), ["PAD_KR_12"])
            self.assertEqual(p._pick_cloud_candidate_locked("t1", android_version="10", region="Vietnam"), ["PAD_VN_10"])

    def test_auto_refresh_pad_adb_uses_enabled_true(self):
        p = self._make_prov()
        p.vsphone_account = {"token": "TOK", "user_id": "59334283"}
        p.cloud_devices["PAD_HK_16"] = {
            "provider": "vsphone",
            "pad_code": "PAD_HK_16",
            "android_version": "16",
            "region": "Hong Kong",
            "ssh_host": "",
            "ssh_key": "",
            "local_port": 0,
            "meta": {},
        }
        calls = []

        def fake_vs(path, body=None, timeout=20):
            calls.append((path, body))
            if path == "userEquipment/padAdb":
                return {
                    "code": 200,
                    "data": {
                        "command": "ssh -oStrictHostKeyChecking=accept-new s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf",
                        "key": "REFRESHED_24H_KEY==",
                        "expireTime": "2026-12-05 15:00:00",
                    },
                }
            if path == "utils/padInfo":
                return {"code": 200, "data": {"phoneNumber": "+85245710003", "simCountry": "HK", "simIso": "CMHK", "publicIp": "122.10.199.78"}}
            raise AssertionError("unexpected path: " + path)

        with patch.object(p, "_vsphone_api_call", side_effect=fake_vs), \
             patch.object(p, "_open_ssh_and_adb_locked", return_value=("localhost:63831", {"abi": "arm64-v8a", "rooted": True})):
            serial, _ = p._connect_cloud_locked("PAD_HK_16")

        self.assertEqual(serial, "localhost:63831")
        self.assertIn(("userEquipment/padAdb", {"padCode": "PAD_HK_16", "enabled": True}), calls)
        self.assertEqual(p.cloud_devices["PAD_HK_16"]["meta"]["phone_number"], "+85245710003")
        self.assertEqual(p.cloud_devices["PAD_HK_16"]["ssh_key"], "REFRESHED_24H_KEY==")

    def test_pad_adb_empty_200_auto_enables_open_online_adb_and_retries(self):
        p = self._make_prov()
        p.vs_cli = None
        p.vsphone_account = {"token": "eyJhbGciOiJIUzI1NiJ9.fake.token"}
        p.register_cloud_device({
            "id": "PAD_ADB_OFF",
            "pad_code": "PAD_ADB_OFF",
            "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 61111:localhost:1 -Nf",
            "ssh_key": "OLD==",
            "expire_at": "2020-01-01 00:00:00",
        })
        calls = []
        pad_adb_count = {"n": 0}

        def fake_vs(path, body):
            calls.append((path, body))
            if path == "userEquipment/padAdb":
                pad_adb_count["n"] += 1
                if pad_adb_count["n"] == 1:
                    return {"code": 200, "msg": "success", "data": None}
                return {
                    "code": 200,
                    "data": {
                        "command": "ssh -oStrictHostKeyChecking=accept-new s@129.227.134.130 -p 1824 -L 63832:localhost:1 -Nf",
                        "key": "ENABLED_KEY==",
                        "expireTime": "2026-12-06 15:00:00",
                    },
                }
            if path == "userEquipment/openOnlineAdb":
                return {"code": 200, "msg": "success"}
            if path == "utils/padInfo":
                return {"code": 200, "data": {}}
            raise AssertionError("unexpected path: " + path)

        with patch.object(p, "_vsphone_api_call", side_effect=fake_vs), \
             patch.object(device_agent.time, "sleep", return_value=None):
            p._refresh_vsphone_pad_adb_locked("PAD_ADB_OFF")

        self.assertIn(("userEquipment/openOnlineAdb", {"padCodes": ["PAD_ADB_OFF"], "openStatus": 1}), calls)
        self.assertEqual(pad_adb_count["n"], 2)
        self.assertEqual(p.cloud_devices["PAD_ADB_OFF"]["ssh_key"], "ENABLED_KEY==")

    def test_shutdown_all_tunnels_terminates_all_managed_ssh_procs(self):
        p = self._make_prov()
        p1, p2 = MagicMock(), MagicMock()
        p1.poll.return_value = None
        p2.poll.return_value = None
        p.cloud_procs["pad-1"] = p1
        p.cloud_procs["pad-2"] = p2
        p.shutdown_all_tunnels()
        p1.terminate.assert_called_once()
        p2.terminate.assert_called_once()
        self.assertEqual(len(p.cloud_procs), 0)


if __name__ == "__main__":
    unittest.main()


class TestLeaseLifecycleAndFailures(unittest.TestCase):
    """Regression tests for the defects found in the systematic cloud-device audit."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _prov(self):
        with patch.object(device_agent, "find_tool", side_effect=lambda name, *a, **kw: "/usr/bin/" + name):
            p = device_agent.Provisioner(self.tmp.name, "test-avd", 5, lambda m: None, start_adb=False)
            p.vs_cli = ""
            return p

    def test_expired_lease_is_reaped_and_tunnel_closed(self):
        p = self._prov()
        p.register_cloud_device({
            "id": "pad-1",
            "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 45001:localhost:1 -Nf",
            "ssh_key": "K",
        })
        serial = "localhost:45001"
        p.leases[serial] = {"task_id": "9999", "leased_at": time.time() - 100, "lease_seconds": 60}
        proc = MagicMock(); proc.poll.return_value = None
        p.cloud_procs["pad-1"] = proc
        calls = []
        with patch.object(p, "_devices", return_value=[serial]), \
             patch.object(p, "_run", side_effect=lambda args, **kw: (calls.append(args), FakeCompleted())[1]):
            p.health()
        self.assertNotIn(serial, p.leases, "expired lease must be reaped")
        self.assertTrue(any(c[-2:] == ["disconnect", serial] for c in calls))
        proc.terminate.assert_called_once()

    def test_live_lease_is_not_reaped(self):
        p = self._prov()
        p.register_cloud_device({"id": "pad-1", "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 45002:localhost:1 -Nf", "ssh_key": "K"})
        serial = "localhost:45002"
        p.leases[serial] = {"task_id": "1234", "leased_at": time.time(), "lease_seconds": 7200}
        with patch.object(p, "_devices", return_value=[serial]), patch.object(p, "_run", return_value=FakeCompleted()):
            p.health()
        self.assertIn(serial, p.leases, "a fresh lease must survive")

    def test_release_leases_by_task_only_frees_that_task(self):
        p = self._prov()
        for pid, port in (("pad-a", 45003), ("pad-b", 45004)):
            p.register_cloud_device({"id": pid, "ssh_command": "ssh s@1.2.3.4 -p 1824 -L %d:localhost:1 -Nf" % port, "ssh_key": "K"})
        p.leases["localhost:45003"] = {"task_id": "111", "leased_at": time.time(), "lease_seconds": 7200}
        p.leases["localhost:45004"] = {"task_id": "222", "leased_at": time.time(), "lease_seconds": 7200}
        with patch.object(p, "_devices", return_value=[]), patch.object(p, "_run", return_value=FakeCompleted()):
            out = p.release_leases_by_task({"task_id": "111"})
        self.assertEqual(out["released"][0]["serial"], "localhost:45003")
        self.assertNotIn("localhost:45003", p.leases)
        self.assertIn("localhost:45004", p.leases, "another task's lease must be untouched")

    def test_sanitize_never_advertises_a_dead_serial(self):
        p = self._prov()
        p.register_cloud_device({"id": "pad-1", "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 45005:localhost:1 -Nf", "ssh_key": "K"})
        # tunnel process gone -> record must not hand out a serial
        rec = p._sanitize_cloud_record("pad-1", p.cloud_devices["pad-1"], connected_serials=set())
        self.assertEqual(rec["serial"], "")
        self.assertFalse(rec["connected"])
        proc = MagicMock(); proc.poll.return_value = None
        p.cloud_procs["pad-1"] = proc
        with patch.object(p, "_port_listening", return_value=True), \
             patch.object(p, "_devices", return_value=["localhost:45005"]):
            rec2 = p._sanitize_cloud_record("pad-1", p.cloud_devices["pad-1"])
        self.assertEqual(rec2["serial"], "localhost:45005")

    def test_connect_honours_android_version_and_region(self):
        p = self._prov()
        fake = {"code": 200, "data": [{"userPads": [
            {"padCode": "PAD_A15_HK", "configName": "VIP", "androidVersion": "15", "armCountryMsg": "Hong Kong", "countryCode": "HK", "signExpirationTimeTamp": 1},
            {"padCode": "PAD_A12_KR", "configName": "VIP", "androidVersion": "12", "armCountryMsg": "South Korea", "countryCode": "KR", "signExpirationTimeTamp": 2},
        ]}]}
        with patch.object(p, "_vsphone_api_call", return_value=fake), patch.object(p, "_devices", return_value=[]):
            p.sync_vsphone_fleet({"token": "TOK", "user_id": "1"})
            p.vsphone_account = {"token": "TOK", "user_id": "1"}
            with patch.object(p, "_connect_cloud_locked", return_value=("localhost:1", {})) as conn:
                p.connect_cloud_device({"android_version": "12", "region": "KR"})
                conn.assert_called_once_with("PAD_A12_KR")
            with self.assertRaises(RuntimeError):
                p.connect_cloud_device({"android_version": "9"})

    def test_vsphone_transient_busy_is_retried(self):
        import urllib.error
        p = self._prov()
        p.vsphone_account = {"token": "TOK", "user_id": "1"}
        results = [{"code": 500, "msg": "System is busy"}, {"code": 200, "data": []}]
        calls = {"n": 0}

        class FakeResp:
            def __init__(self, payload):
                self._payload = json.dumps(payload).encode()
            def read(self):
                return self._payload
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=20):
            payload = results[min(calls["n"], len(results) - 1)]
            calls["n"] += 1
            return FakeResp(payload)

        with patch.object(device_agent.urllib.request, "urlopen", side_effect=fake_urlopen), \
             patch.object(device_agent.time, "sleep", return_value=None):
            out = p._vsphone_api_call("userEquipment/list")
        self.assertEqual(out["code"], 200)
        self.assertEqual(calls["n"], 2, "the busy response must be retried once")

    def test_pad_adb_failures_cool_down_dead_pad(self):
        p = self._prov()
        p.register_cloud_device({"id": "pad-bad", "pad_code": "ACPBAD",
                                 "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 45011:localhost:1 -Nf", "ssh_key": "K"})
        p.register_cloud_device({"id": "pad-good", "pad_code": "ACPGOOD",
                                 "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 45012:localhost:1 -Nf", "ssh_key": "K"})
        attempts = []

        def fake_connect(dev_id):
            attempts.append(dev_id)
            if dev_id == "pad-bad":
                raise RuntimeError("vsphone padAdb failed for ACPBAD (code=1210 msg=Permission verification failed)")
            return ("localhost:45012", {})

        with patch.object(p, "_connect_cloud_locked", side_effect=fake_connect), \
             patch.object(p, "_devices", return_value=[]), \
             patch.object(p, "_prepare_and_install_device",
                          return_value={"ok": True, "serial": "localhost:45012", "device_type": "cloud_real"}):
            for i in range(device_agent.PAD_ADB_FAILURE_THRESHOLD):
                out = p.ensure({"prefer": "cloud", "task_id": "t%d" % i})
                self.assertTrue(out["ok"], "good pad must serve while bad pad keeps failing")
            attempts.clear()
            out = p.ensure({"prefer": "cloud", "task_id": "t9"})
            self.assertTrue(out["ok"])
            self.assertEqual(attempts, ["pad-good"], "cooled-down pad must be skipped entirely, not retried")
            # Explicit targeting of a cooled-down pad fails fast with the reason, no VSPhone call.
            attempts.clear()
            with self.assertRaisesRegex(RuntimeError, "cooldown"):
                p.ensure({"prefer": "cloud", "device_id": "pad-bad", "task_id": "tx"})
            self.assertEqual(attempts, [])

        # Cooldown expiry restores eligibility (and clears the strike count).
        p.pad_cooldown_until["pad-bad"] = time.time() - 1
        with p.lock:
            cands = p._pick_cloud_candidate_locked("t10", connected=set())
        self.assertIn("pad-bad", cands)

    def test_non_padadb_failures_do_not_cool_down(self):
        p = self._prov()
        p.register_cloud_device({"id": "pad-1", "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 45013:localhost:1 -Nf", "ssh_key": "K"})
        for _ in range(device_agent.PAD_ADB_FAILURE_THRESHOLD + 1):
            p._note_cloud_connect_failure("pad-1", RuntimeError("ssh tunnel timeout"))
        with p.lock:
            self.assertFalse(p._pad_in_cooldown_locked("pad-1"))
        err = RuntimeError("vsphone padAdb failed for X (code=1210 msg=Permission verification failed)")
        for _ in range(device_agent.PAD_ADB_FAILURE_THRESHOLD - 1):
            p._note_cloud_connect_failure("pad-1", err)
        with p.lock:
            self.assertFalse(p._pad_in_cooldown_locked("pad-1"), "below threshold must not cool down")
        p._note_cloud_connect_failure("pad-1", err)
        with p.lock:
            self.assertTrue(p._pad_in_cooldown_locked("pad-1"))
        # A successful connect clears both the strikes and the cooldown.
        p._note_cloud_connect_success("pad-1")
        with p.lock:
            self.assertFalse(p._pad_in_cooldown_locked("pad-1"))
        self.assertNotIn("pad-1", p.pad_adb_failures)


class TestCloudDeviceHardeningFixes(unittest.TestCase):
    """TDD regression tests for all 5 remaining cloud-device weaknesses."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _prov(self):
        with patch.object(device_agent, "find_tool", side_effect=lambda name, *a, **kw: "/usr/bin/" + name):
            p = device_agent.Provisioner(self.tmp.name, "test-avd", 5, lambda m: None, start_adb=False)
            p.vs_cli = ""
            return p

    def test_explicit_device_id_rejects_double_booking_across_tasks(self):
        p = self._prov()
        p.register_cloud_device({
            "id": "pad-lock",
            "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 45101:localhost:1 -Nf",
            "ssh_key": "K",
        })
        with patch.object(p, "_connect_cloud_locked", return_value=("localhost:45101", {"abi": "arm64-v8a"})), \
             patch.object(p, "_devices", return_value=["localhost:45101"]), \
             patch.object(p, "_booted", return_value=True), \
             patch.object(p, "_run", return_value=FakeCompleted("package:com.a\n")):
            r1 = p.ensure({"device_id": "pad-lock", "task_id": "task-A", "package": "com.a"})
            self.assertEqual(r1["serial"], "localhost:45101")

            # Another task explicitly targeting the same pad MUST be rejected (no silent double-booking)
            with self.assertRaises(RuntimeError) as ctx:
                p.ensure({"device_id": "pad-lock", "task_id": "task-B", "package": "com.b"})
            self.assertIn("leased by task", str(ctx.exception).lower())

            # Same task may reuse its own leased pad cleanly
            r_same = p.ensure({"device_id": "pad-lock", "task_id": "task-A", "package": "com.a"})
            self.assertEqual(r_same["serial"], "localhost:45101")

    def test_leases_persist_across_restart_with_0600(self):
        p1 = self._prov()
        p1.register_cloud_device({
            "id": "pad-dur",
            "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 45102:localhost:1 -Nf",
            "ssh_key": "K",
        })
        with patch.object(p1, "_connect_cloud_locked", return_value=("localhost:45102", {})), \
             patch.object(p1, "_devices", return_value=["localhost:45102"]), \
             patch.object(p1, "_booted", return_value=True), \
             patch.object(p1, "_run", return_value=FakeCompleted("package:com.a\n")):
            p1.ensure({"device_id": "pad-dur", "task_id": "task-persist", "package": "com.a"})

        leases_path = os.path.join(self.tmp.name, "leases.json")
        self.assertTrue(os.path.isfile(leases_path), "leases.json must be persisted on disk")
        self.assertEqual(stat.S_IMODE(os.stat(leases_path).st_mode), 0o600)

        # Fresh Provisioner on the same data_root must restore the active lease
        p2 = self._prov()
        self.assertIn("localhost:45102", p2.leases)
        self.assertEqual(p2.leases["localhost:45102"]["task_id"], "task-persist")

    def test_same_task_stealth_lease_is_reusable_by_candidate_picker(self):
        p = self._prov()
        p.register_cloud_device({
            "id": "pad-stealth",
            "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 45103:localhost:1 -Nf",
            "ssh_key": "K",
        })
        p.leases["localhost:45103"] = {
            "task_id": "stealth-84-abcdef",
            "leased_at": time.time(),
            "lease_seconds": 7200,
            "device_id": "pad-stealth",
        }
        p.pending_leases["pad-stealth"] = "stealth-84-abcdef"
        with patch.object(p, "_devices", return_value=["localhost:45103"]):
            self.assertEqual(p._pick_cloud_candidate_locked("84"), ["pad-stealth"])
            self.assertEqual(p._pick_cloud_candidate_locked("85"), [])

    def test_health_does_not_block_behind_slow_device_ensure(self):
        import threading
        p = self._prov()
        p.register_cloud_device({
            "id": "pad-slow",
            "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 45103:localhost:1 -Nf",
            "ssh_key": "K",
        })
        apk_path = os.path.join(self.tmp.name, "slow.apk")
        with open(apk_path, "wb") as f:
            f.write(b"PK")

        in_install = threading.Event()
        release_install = threading.Event()

        def slow_install(serial, path):
            in_install.set()
            release_install.wait(timeout=2.0)

        err_holder = []

        def run_ensure():
            try:
                p.ensure({"device_id": "pad-slow", "task_id": "t-slow", "apk": "slow.apk"})
            except Exception as e:
                err_holder.append(e)

        with patch.object(p, "_connect_cloud_locked", return_value=("localhost:45103", {})), \
             patch.object(p, "_install_artifact", side_effect=slow_install), \
             patch.object(p, "_devices", return_value=["localhost:45103"]), \
             patch.object(p, "_booted", return_value=True), \
             patch.object(p, "_run", return_value=FakeCompleted("")):
            th = threading.Thread(target=run_ensure)
            th.start()
            self.assertTrue(in_install.wait(timeout=1.0), "ensure never reached install")
            t0 = time.time()
            h = p.health()
            dt = time.time() - t0
            release_install.set()
            th.join(timeout=2.0)

        self.assertFalse(err_holder, "ensure raised: %r" % err_holder)
        self.assertTrue(h["ok"])
        self.assertLess(dt, 0.25, "health() blocked for %.2fs behind slow install!" % dt)

    def test_parallel_ensures_on_two_pads_run_concurrently(self):
        import threading
        p = self._prov()
        p.register_cloud_device({"id": "pad-p1", "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 45104:localhost:1 -Nf", "ssh_key": "K"})
        p.register_cloud_device({"id": "pad-p2", "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 45105:localhost:1 -Nf", "ssh_key": "K"})
        apk_path = os.path.join(self.tmp.name, "par.apk")
        with open(apk_path, "wb") as f:
            f.write(b"PK")

        both_in = threading.Barrier(2, timeout=1.5)
        results = []

        def slow_install(serial, path):
            both_in.wait()

        def worker(tid):
            res = p.ensure({"prefer": "cloud", "task_id": tid, "apk": "par.apk"})
            results.append(res["serial"])

        def fake_conn(dev_id):
            return ("localhost:45104" if dev_id == "pad-p1" else "localhost:45105"), {}

        with patch.object(p, "_connect_cloud_locked", side_effect=fake_conn), \
             patch.object(p, "_install_artifact", side_effect=slow_install), \
             patch.object(p, "_devices", return_value=["localhost:45104", "localhost:45105"]), \
             patch.object(p, "_booted", return_value=True), \
             patch.object(p, "_run", return_value=FakeCompleted("")):
            t1 = threading.Thread(target=worker, args=("t1",))
            t2 = threading.Thread(target=worker, args=("t2",))
            t1.start(); t2.start()
            t1.join(timeout=2.5); t2.join(timeout=2.5)

        self.assertEqual(len(results), 2, "both parallel ensures must complete concurrently via barrier")
        self.assertEqual(len(set(results)), 2, "parallel tasks must get distinct pads")

    def test_cloud_adb_transport_drop_heals_and_retries_once(self):
        p = self._prov()
        p.register_cloud_device({"id": "pad-heal", "ssh_command": "ssh s@1.2.3.4 -p 1824 -L 45106:localhost:1 -Nf", "ssh_key": "K"})
        apk_path = os.path.join(self.tmp.name, "heal.apk")
        with open(apk_path, "wb") as f:
            f.write(b"PK")

        attempts = {"install": 0, "connect": 0}

        def fake_connect(dev_id):
            attempts["connect"] += 1
            return "localhost:45106", {}

        def flaky_install(serial, path):
            attempts["install"] += 1
            if attempts["install"] == 1:
                raise RuntimeError("adb push failed: error: device 'localhost:45106' not found")

        with patch.object(p, "_connect_cloud_locked", side_effect=fake_connect), \
             patch.object(p, "_install_artifact", side_effect=flaky_install), \
             patch.object(p, "_devices", return_value=["localhost:45106"]), \
             patch.object(p, "_booted", return_value=True), \
             patch.object(p, "_run", return_value=FakeCompleted("")):
            out = p.ensure({"device_id": "pad-heal", "task_id": "t-heal", "apk": "heal.apk"})

        self.assertTrue(out["ok"])
        self.assertEqual(attempts["install"], 2, "dropped cloud install must retry once")
        self.assertEqual(attempts["connect"], 2, "tunnel must be re-established before retry")

    def test_match_android_version_supports_ranges_and_comparators(self):
        d10 = {"android_version": "10"}
        d12 = {"android_version": "12"}
        d15 = {"android_version": "15"}
        d16 = {"android_version": "16"}
        self.assertTrue(device_agent.match_android_version(d12, "12"))
        self.assertFalse(device_agent.match_android_version(d15, "12"))
        self.assertTrue(device_agent.match_android_version(d15, ">=12"))
        self.assertFalse(device_agent.match_android_version(d10, ">=12"))
        self.assertTrue(device_agent.match_android_version(d15, ">12"))
        self.assertFalse(device_agent.match_android_version(d12, ">12"))
        self.assertTrue(device_agent.match_android_version(d12, "<=14"))
        self.assertFalse(device_agent.match_android_version(d15, "<=14"))
        self.assertTrue(device_agent.match_android_version(d12, "<13"))
        self.assertFalse(device_agent.match_android_version(d12, "<12"))
        self.assertTrue(device_agent.match_android_version(d16, "13+"))
        self.assertFalse(device_agent.match_android_version(d12, "13+"))
        self.assertTrue(device_agent.match_android_version(d12, "12-15"))
        self.assertTrue(device_agent.match_android_version(d15, "12-15"))
        self.assertFalse(device_agent.match_android_version(d16, "12-15"))
        self.assertFalse(device_agent.match_android_version(d10, "12-15"))
        self.assertFalse(device_agent.match_android_version(d12, "garbage-spec"))


class TestAdbAllInterfacesGuard(unittest.TestCase):
    """The adb server must listen on a wildcard address or the published port is unusable.

    Live failure (2026-12-11): the server inside the device agent was running as
    `adb -L tcp:5037 fork-server server` with no -a, so it bound 127.0.0.1 only. The
    published 172.17.0.1:5037 therefore had no backend (connection refused) while the
    agent's own HTTP port 8799 stayed reachable, and Obsidra's adb client failed with
    "protocol fault ... Connection reset by peer". The provisioner repaired this only
    at startup, so any later daemon restart left it broken until the agent restarted.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _make_prov(self):
        with patch.object(device_agent, "find_tool", side_effect=lambda name, *a, **kw: "/usr/bin/" + name):
            return device_agent.Provisioner(self.tmp.name, "test-avd", 5, lambda m: None, start_adb=False)

    def _write_tcp(self, rows):
        path = os.path.join(self.tmp.name, "tcp")
        with open(path, "w") as f:
            f.write("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
            for row in rows:
                f.write(row + "\n")
        return path

    def test_loopback_only_is_detected_as_broken(self):
        p = self._make_prov()
        path = self._write_tcp(["   0: 0100007F:13AD 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345"])
        empty6 = os.path.join(self.tmp.name, "tcp6")
        open(empty6, "w").write("header\n")
        self.assertFalse(p._adb_listening_all_interfaces(path, empty6),
                         "a loopback-only adb listener must be repaired, not trusted")

    def test_wildcard_bind_is_accepted(self):
        p = self._make_prov()
        path = self._write_tcp(["   0: 00000000:13AD 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345"])
        empty6 = os.path.join(self.tmp.name, "tcp6")
        open(empty6, "w").write("header\n")
        self.assertTrue(p._adb_listening_all_interfaces(path, empty6))

    def test_unreadable_proc_table_does_not_churn_the_daemon(self):
        p = self._make_prov()
        missing = os.path.join(self.tmp.name, "nope")
        self.assertTrue(p._adb_listening_all_interfaces(missing, missing),
                        "unknown state must not kill a possibly healthy daemon")
        self.assertEqual(p._adb_listening_state(missing, missing), "unknown")

    def test_listening_state_classifies_wildcard_loopback_and_none(self):
        p = self._make_prov()
        empty6 = os.path.join(self.tmp.name, "tcp6-empty")
        open(empty6, "w").write("header\n")
        wildcard = self._write_tcp([
            "   0: 00000000:13AD 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345"])
        self.assertEqual(p._adb_listening_state(wildcard, empty6), "wildcard")
        loopback = self._write_tcp([
            "   0: 0100007F:13AD 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345"])
        self.assertEqual(p._adb_listening_state(loopback, empty6), "loopback")
        none = self._write_tcp([])
        self.assertEqual(p._adb_listening_state(none, empty6), "none")

    def test_ensure_repairs_when_server_is_loopback_only(self):
        p = self._make_prov()
        p._adb_listening_all_interfaces = lambda *a, **kw: False
        repaired = []
        p._ensure_adb_all_interfaces = lambda: repaired.append(True)
        p._reap_expired_leases = lambda: None
        try:
            p.ensure({"prefer": "local", "avd": "test-avd"})
        except Exception:
            pass  # downstream device provisioning is irrelevant here
        self.assertEqual(repaired, [True], "ensure() must repair a loopback-only adb server before use")

    def test_ensure_restarts_when_adb_server_is_unresponsive(self):
        p = self._make_prov()
        p._adb_listening_all_interfaces = lambda *a, **kw: True
        p._adb_responding = lambda *a, **kw: False
        restarted = []
        p._restart_adb = lambda: restarted.append(True)
        p._reap_expired_leases = lambda: None
        try:
            p.ensure({"prefer": "local", "avd": "test-avd"})
        except Exception:
            pass
        self.assertEqual(restarted, [True], "ensure() must restart a hung adb server before use")

    def test_restart_adb_forced_kill_start_when_procfs_unavailable(self):
        p = self._make_prov()
        p._kill_adb_processes = MagicMock()
        p._adb_listening_state = MagicMock(return_value="unknown")
        calls = []

        def fake_run(args, **kw):
            calls.append(args)
            return FakeCompleted()

        p._run = MagicMock(side_effect=fake_run)
        p._adb_responding = MagicMock(return_value=True)
        with patch.object(device_agent.time, "sleep") as slept:
            ok = p._restart_adb()
        self.assertTrue(ok)
        self.assertEqual(calls, [
            ["/usr/bin/adb", "kill-server"],
            ["/usr/bin/adb", "-a", "-P", "5037", "start-server"],
        ])
        p._adb_responding.assert_called_once()
        slept.assert_not_called()

    def test_restart_adb_forced_path_verifies_and_reports_failure(self):
        p = self._make_prov()
        p._kill_adb_processes = MagicMock()
        p._adb_listening_state = MagicMock(return_value="unknown")
        p._run = MagicMock(return_value=FakeCompleted())
        p._adb_responding = MagicMock(return_value=False)
        self.assertFalse(p._restart_adb())
        p._adb_responding.assert_called_once()

    def test_restart_adb_waits_for_supervisor_rebind_first(self):
        p = self._make_prov()
        p._kill_adb_processes = MagicMock()
        # initial state, then loopback until the supervisor rebinds on the next tick
        p._adb_listening_state = MagicMock(side_effect=["loopback", "loopback", "wildcard"])
        p._run = MagicMock()
        p._adb_responding = MagicMock(return_value=True)
        with patch.object(device_agent.time, "sleep") as slept:
            ok = p._restart_adb()
        self.assertTrue(ok)
        p._run.assert_not_called()
        slept.assert_called_once_with(0.25)
        p._adb_responding.assert_called_once()

    def test_health_bounded_and_degraded_when_adb_unrecovered(self):
        p = self._make_prov()
        p._reap_expired_leases = lambda: None
        p._devices = MagicMock(side_effect=[RuntimeError("adb devices hung"), RuntimeError("still hung")])
        p._restart_adb = MagicMock(return_value=False)
        h = p.health()
        self.assertTrue(h["ok"])
        self.assertFalse(h["adb_ok"])
        self.assertTrue(h["degraded"])
        self.assertEqual(h["adb_recovery"], "failed")
        self.assertEqual(h["adb_devices"], [])
        self.assertIn("still hung", h["adb_error"])
        self.assertEqual([c.kwargs.get("timeout") for c in p._devices.call_args_list],
                         [device_agent.HEALTH_ADB_PROBE_TIMEOUT,
                          device_agent.HEALTH_ADB_RETRY_TIMEOUT])
        p._restart_adb.assert_called_once_with(
            wait_attempts=device_agent.HEALTH_ADB_RESTART_WAIT_ATTEMPTS,
            command_timeout=device_agent.HEALTH_ADB_RESTART_CMD_TIMEOUT,
            verify_timeout=device_agent.HEALTH_ADB_RESTART_VERIFY_TIMEOUT,
        )

    def test_health_restarts_hung_adb_and_stays_up(self):
        p = self._make_prov()
        p._reap_expired_leases = lambda: None
        restarted = []
        p._restart_adb = MagicMock(side_effect=lambda **kw: (restarted.append(True), True)[1])
        p._devices = MagicMock(side_effect=[RuntimeError("adb devices hung"), []])
        h = p.health()
        self.assertTrue(h["ok"])
        self.assertTrue(h["adb_ok"])
        self.assertFalse(h["degraded"])
        self.assertEqual(h["adb_recovery"], "recovered")
        self.assertEqual(restarted, [True], "health() must restart a hung adb server once")
        self.assertEqual(h["adb_devices"], [])


class TestSMSInbox(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _prov(self):
        with patch.object(device_agent, "find_tool", side_effect=lambda name, *a, **kw: "/usr/bin/" + name):
            p = device_agent.Provisioner(self.tmp.name, "test-avd", 5, lambda m: None, start_adb=False)
            p.vs_cli = ""
            return p

    SAMPLE = (
        "Row: 0 address=+85212345678, body=Your code is 482 913, do not share, date=1700000000000, type=1\n"
        "Row: 1 address=Google, body=G-482913 is your verification code, date=1700000001000, type=1\n"
    )

    def test_parse_rows_with_commas_in_body(self):
        msgs = device_agent.parse_sms_content_query(self.SAMPLE, 20)
        self.assertEqual(len(msgs), 2)
        self.assertEqual(msgs[0]["address"], "+85212345678")
        self.assertEqual(msgs[0]["body"], "Your code is 482 913, do not share")
        self.assertEqual(msgs[0]["date"], "1700000000000")
        self.assertEqual(msgs[0]["type"], "1")
        self.assertEqual(msgs[1]["body"], "G-482913 is your verification code")
        self.assertEqual(device_agent.parse_sms_content_query("", 20), [])

    def test_sms_inbox_uses_argv_list_and_caps_limit(self):
        p = self._prov()
        calls = []

        def fake_run(args, timeout=120, check=False):
            calls.append(args)
            rows = "".join(
                "Row: %d address=+1, body=msg%d, date=%d, type=1\n" % (i, i, 1700000000000 + i)
                for i in range(60)
            )
            return FakeCompleted(rows)

        with patch.object(p, "_run", side_effect=fake_run):
            out = p.sms_inbox({"serial": "localhost:45001", "limit": 500})
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["messages"]), 50, "limit must cap at 50")
        self.assertEqual(
            calls[0][-7:],
            ["shell", "content", "query", "--uri", "content://sms/inbox",
             "--projection", "address:body:date:type"],
        )
        self.assertEqual(calls[0][1:3], ["-s", "localhost:45001"])

    def test_sms_inbox_rejects_bad_serial(self):
        p = self._prov()
        for bad in ("", "emulator-5554; rm -rf /", "a b", "$(id)"):
            with self.assertRaises(ValueError):
                p.sms_inbox({"serial": bad})
