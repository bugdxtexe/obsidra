import json
import os
import stat
import tempfile
import unittest
from unittest.mock import patch

import device_agent


class TestVSPhoneAKSKAuth(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        with patch.object(device_agent, "find_tool", side_effect=lambda name, *a, **kw: "/usr/bin/" + name):
            self.p = device_agent.Provisioner(self.tmp.name, "test-avd", 5, lambda m: None, start_adb=False)
            self.p.vs_cli = ""

    def _register(self, pad_code="PAD_AKSK"):
        return self.p.register_cloud_device({
            "id": pad_code,
            "pad_code": pad_code,
            "ssh_command": "ssh -oStrictHostKeyChecking=accept-new s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf",
            "ssh_key": "OLD_KEY==",
            "expire_at": "2020-01-01 00:00:00",
        })

    def test_aksk_pad_adb_preferred_over_expired_web_token(self):
        p = self.p
        self._register("PAD_AKSK")
        p.vsphone_account = {
            "token": "EXPIRED_WEB_TOKEN",
            "user_id": "59334283",
            "access_key": "AK_TEST",
            "secret_key": "SK_TEST",
        }
        v2_calls = []

        def fake_v2(path, body, timeout=25):
            v2_calls.append((path, body))
            if path == "/vsphone/api/padApi/openOnlineAdb":
                return {
                    "code": 200,
                    "msg": "success",
                    "data": [{"padCode": "PAD_AKSK", "taskResult": "success", "taskStatus": 3}],
                }
            if path == "/vsphone/api/padApi/adb":
                return {
                    "code": 200,
                    "msg": "success",
                    "data": {
                        "command": "ssh -oStrictHostKeyChecking=accept-new s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf",
                        "key": "AKSK_KEY==",
                        "expireTime": "2026-12-29 15:00:00",
                    },
                }
            if path == "/vsphone/api/padApi/padInfo":
                return {"code": 200, "msg": "success", "data": {}}
            raise AssertionError("unexpected AK/SK path: " + path)

        web_calls = []

        def fake_web(path, body=None, timeout=20):
            web_calls.append(path)
            return {"code": 2017, "msg": "Login expired, please log in again"}

        with patch.object(p, "_vs_v2_post", side_effect=fake_v2), \
             patch.object(p, "_vsphone_api_call", side_effect=fake_web), \
             patch.object(device_agent.time, "sleep", return_value=None):
            p._refresh_vsphone_pad_adb_locked("PAD_AKSK")

        self.assertIn(("/vsphone/api/padApi/adb", {
            "padCode": "PAD_AKSK",
            "enable": True,
            "expireMinutes": device_agent.VS_PAD_ADB_TTL_MINUTES,
        }), v2_calls)
        self.assertEqual(v2_calls[0][0], "/vsphone/api/padApi/openOnlineAdb")
        self.assertEqual(v2_calls[0][1], {"padCodes": ["PAD_AKSK"], "openStatus": 1})
        self.assertFalse(any("padAdb" in c for c in web_calls), "expired web token must not be used for padAdb")
        dev = p.cloud_devices["PAD_AKSK"]
        self.assertEqual(dev["ssh_key"], "AKSK_KEY==")
        self.assertEqual(dev["expire_at"], "2026-12-29 15:00:00")
        self.assertEqual(p.vsphone_auth_error, "")
        auth = p._vsphone_auth_status()
        self.assertEqual(auth["pad_adb_auth"], "aksk")
        self.assertTrue(auth["pad_adb_ready"])

    def test_aksk_pad_adb_enables_online_adb_before_requesting_credentials(self):
        p = self.p
        p.vsphone_account = {"access_key": "AK_TEST", "secret_key": "SK_TEST"}
        calls = []
        n = {"adb": 0}

        def fake_v2(path, body, timeout=25):
            calls.append((path, body))
            if path == "/vsphone/api/padApi/openOnlineAdb":
                return {
                    "code": 200,
                    "msg": "success",
                    "data": [{"padCode": "PAD_OFF", "taskResult": "success", "taskStatus": 3}],
                }
            if path == "/vsphone/api/padApi/adb":
                n["adb"] += 1
                if n["adb"] == 1:
                    return {"code": 200, "msg": "success", "data": {}}
                return {
                    "code": 200,
                    "msg": "success",
                    "data": {
                        "command": "ssh s@129.227.134.130 -p 1824 -L 63832:localhost:1 -Nf",
                        "key": "ENABLED_AKSK_KEY==",
                        "expireTime": "2026-12-29 16:00:00",
                    },
                }
            raise AssertionError("unexpected AK/SK path: " + path)

        with patch.object(p, "_vs_v2_post", side_effect=fake_v2), \
             patch.object(device_agent.time, "sleep", return_value=None):
            data = p._vs_api_adb_from_aksk("PAD_OFF")

        self.assertEqual(data["key"], "ENABLED_AKSK_KEY==")
        self.assertEqual([c[0] for c in calls], [
            "/vsphone/api/padApi/openOnlineAdb",
            "/vsphone/api/padApi/adb",
            "/vsphone/api/padApi/adb",
        ])
        self.assertEqual(calls[0][1], {"padCodes": ["PAD_OFF"], "openStatus": 1})

    def test_aksk_open_online_adb_failure_stops_before_credentials(self):
        p = self.p
        p.vsphone_account = {"access_key": "AK_FAIL", "secret_key": "SK_FAIL"}
        calls = []

        def fake_v2(path, body, timeout=25):
            calls.append(path)
            if path == "/vsphone/api/padApi/openOnlineAdb":
                return {
                    "code": 200, "msg": "success",
                    "data": [{"padCode": "PAD_BUSY", "taskResult": "fail", "errorMsg": "adb switch failed"}],
                }
            raise AssertionError("credentials must not be fetched after openOnlineAdb failure")

        with patch.object(p, "_vs_v2_post", side_effect=fake_v2):
            with self.assertRaisesRegex(RuntimeError, "openOnlineAdb failed for PAD_BUSY: adb switch failed"):
                p._vs_api_adb_from_aksk("PAD_BUSY")
        self.assertEqual(calls, ["/vsphone/api/padApi/openOnlineAdb"])

    def test_fleet_sync_aksk_infos_preserves_metadata_and_persists_keys(self):
        p = self.p
        p.vsphone_account = {"token": "EXPIRED_WEB_TOKEN", "user_id": "59334283"}
        p.register_cloud_device({
            "id": "PAD_HK_16",
            "pad_code": "PAD_HK_16",
            "ssh_command": "ssh s@129.227.134.130 -p 1824 -L 63831:localhost:1 -Nf",
            "ssh_key": "KEEP_KEY==",
            "expire_at": "2026-12-29 15:00:00",
        })
        p.cloud_devices["PAD_HK_16"].update({
            "label": "VIP Android 16 (Hong Kong)",
            "android_version": "16",
            "region": "Hong Kong",
            "country_code": "HK",
            "tier": "VIP",
        })
        calls = []

        def fake_v2(path, body, timeout=25):
            calls.append((path, body))
            if path == "/vsphone/api/padApi/infos":
                return {
                    "code": 200,
                    "msg": "success",
                    "data": {
                        "page": 1,
                        "rows": 100,
                        "total": 2,
                        "totalPage": 1,
                        "pageData": [
                            {"padCode": "PAD_HK_16", "imageVersion": "android16", "padStatus": 10},
                            {"padCode": "PAD_NEW_15", "imageVersion": "android15", "padStatus": 10},
                        ],
                    },
                }
            raise AssertionError("unexpected AK/SK path: " + path)

        with patch.object(p, "_vs_v2_post", side_effect=fake_v2), \
             patch.object(p, "_vsphone_api_call", side_effect=AssertionError("web token must not be used")), \
             patch.object(p, "_devices", return_value=[]):
            out = p.sync_vsphone_fleet({
                "token": "EXPIRED_WEB_TOKEN",
                "user_id": "59334283",
                "access_key": "AK_NEW",
                "secret_key": "SK_NEW",
            })

        self.assertTrue(out["ok"])
        self.assertEqual(out["synced_count"], 2)
        self.assertEqual(calls[0][0], "/vsphone/api/padApi/infos")
        self.assertEqual(calls[0][1], {"page": 1, "rows": 100})
        old = p.cloud_devices["PAD_HK_16"]
        self.assertEqual(old["region"], "Hong Kong")
        self.assertEqual(old["tier"], "VIP")
        self.assertEqual(old["android_version"], "16")
        self.assertEqual(old["ssh_key"], "KEEP_KEY==")
        new = p.cloud_devices["PAD_NEW_15"]
        self.assertEqual(new["android_version"], "15")
        self.assertEqual(p.vsphone_account["access_key"], "AK_NEW")
        self.assertEqual(p.vsphone_account["secret_key"], "SK_NEW")
        self.assertEqual(stat.S_IMODE(os.stat(p.vsphone_acct_path).st_mode), 0o600)
        rendered = json.dumps(out)
        for secret in ("AK_NEW", "SK_NEW", "EXPIRED_WEB_TOKEN"):
            self.assertNotIn(secret, rendered)

    def test_login_expired_does_not_cooldown_pads_and_short_circuits(self):
        p = self.p
        p.vsphone_account = {"token": "EXPIRED_WEB_TOKEN", "user_id": "59334283"}
        self._register("PAD_ONE")
        self._register("PAD_TWO")
        attempts = []

        def fake_connect(dev_id):
            attempts.append(dev_id)
            raise RuntimeError("vsphone padAdb failed for %s (code=2017 msg=Login expired, please log in again)" % dev_id)

        with patch.object(p, "_connect_cloud_locked", side_effect=fake_connect), \
             patch.object(p, "_devices", return_value=[]):
            with self.assertRaisesRegex(RuntimeError, "login expired|Login expired|cloud device connect failed"):
                p.connect_cloud_device({})
            self.assertEqual(len(attempts), 1, "global auth error must short-circuit the candidate loop")
            self.assertEqual(p.pad_cooldown_until, {}, "global auth error must not cool down pads")
            self.assertFalse(p.pad_adb_failures)
            h = p.health()
        self.assertTrue(h["vsphone_login_expired"])
        self.assertIn("login expired", h["vsphone_auth_error"].lower())
        self.assertFalse(h["vsphone_aksk_configured"])
        self.assertFalse(h["vsphone_pad_adb_ready"])
        self.assertFalse(h["vsphone_auto_refresh"])

    def test_fleet_sync_prunes_unleased_stale_pad_but_keeps_active_one(self):
        p = self.p
        p.vsphone_account = {"access_key": "AK_TEST", "secret_key": "SK_TEST", "user_id": "59334283"}
        self._register("PAD_CURRENT")
        self._register("PAD_STALE")
        p.cloud_devices["PAD_STALE"]["expire_at"] = "2026-12-29 15:00:00"

        def fake_v2(path, body, timeout=25):
            if path == "/vsphone/api/padApi/infos":
                return {
                    "code": 200, "msg": "success",
                    "data": {
                        "page": 1, "rows": 100, "total": 1, "totalPage": 1,
                        "pageData": [{"padCode": "PAD_CURRENT", "imageVersion": "android16"}],
                    },
                }
            raise AssertionError("unexpected AK/SK path: " + path)

        with patch.object(p, "_vs_v2_post", side_effect=fake_v2), \
             patch.object(p, "_devices", return_value=[]):
            out = p.sync_vsphone_fleet({"access_key": "AK_TEST", "secret_key": "SK_TEST", "user_id": "59334283"})
        self.assertTrue(out["ok"])
        self.assertIn("PAD_CURRENT", p.cloud_devices)
        self.assertNotIn("PAD_STALE", p.cloud_devices)

    def test_health_reports_aksk_auth_without_web_token_and_no_secret_echo(self):
        p = self.p
        p.vsphone_account = {"access_key": "AK_TEST", "secret_key": "SK_TEST", "user_id": "59334283"}
        with patch.object(p, "_devices", return_value=[]):
            h = p.health()
        self.assertEqual(h["vsphone_pad_adb_auth"], "aksk")
        self.assertTrue(h["vsphone_aksk_configured"])
        self.assertFalse(h["vsphone_web_token_configured"])
        self.assertTrue(h["vsphone_pad_adb_ready"])
        self.assertTrue(h["vsphone_auto_refresh"])
        self.assertFalse(h["vsphone_login_expired"])
        rendered = json.dumps(h)
        self.assertNotIn("AK_TEST", rendered)
        self.assertNotIn("SK_TEST", rendered)

    def test_partial_aksk_is_not_reported_configured(self):
        p = self.p
        p.vsphone_account = {"access_key": "AK_ONLY", "user_id": "59334283"}
        auth = p._vsphone_auth_status()
        self.assertFalse(auth["aksk_configured"])
        self.assertEqual(auth["pad_adb_auth"], "none")
        self.assertFalse(auth["pad_adb_ready"])

    def test_aksk_instance_not_found_is_pad_specific_and_skips_expired_web_token(self):
        p = self.p
        self._register("PAD_STALE")
        p.vsphone_account = {
            "token": "EXPIRED_WEB_TOKEN",
            "user_id": "59334283",
            "access_key": "AK_TEST",
            "secret_key": "SK_TEST",
        }
        web_calls = []

        def fake_v2(path, body, timeout=25):
            if path == "/vsphone/api/padApi/openOnlineAdb":
                return {"code": 2020, "msg": "Instance not found", "data": None}
            raise AssertionError("unexpected AK/SK path: " + path)

        def fake_web(path, body=None, timeout=20):
            web_calls.append(path)
            return {"code": 2017, "msg": "Login expired, please log in again"}

        with patch.object(p, "_vs_v2_post", side_effect=fake_v2), \
             patch.object(p, "_vsphone_api_call", side_effect=fake_web), \
             patch.object(device_agent.time, "sleep", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "Instance not found"):
                p._refresh_vsphone_pad_adb_locked("PAD_STALE")

        self.assertEqual(web_calls, [], "pad-specific Instance not found must not call the expired web token")
        self.assertNotIn("PAD_STALE", p.cloud_devices)
        self.assertEqual(p.vsphone_auth_error, "")
        self.assertFalse(p._is_vsphone_auth_failure(
            RuntimeError("code=2020 Instance not found; code=2017 Login expired, please log in again")))

    def test_instance_not_found_skips_stale_candidate_and_uses_next_pad(self):
        p = self.p
        p.vsphone_account = {"access_key": "AK_TEST", "secret_key": "SK_TEST"}
        self._register("PAD_A_STALE")
        self._register("PAD_Z_LIVE")
        for pad in ("PAD_A_STALE", "PAD_Z_LIVE"):
            p.cloud_devices[pad].update({
                "region": "Hong Kong",
                "country_code": "HK",
                "android_version": "17",
                "ssh_host": "h",
                "ssh_key": "k",
            })
        attempts = []

        def fake_connect(dev_id):
            attempts.append(dev_id)
            if dev_id == "PAD_A_STALE":
                raise RuntimeError(
                    "vsphone padAdb failed for PAD_A_STALE: AK/SK padApi: "
                    "vsphone AK/SK openOnlineAdb failed for PAD_A_STALE (code=2020 msg=Instance not found)")
            return "localhost:5555", {"android_version": "17", "region": "Hong Kong"}

        with patch.object(p, "_connect_cloud_locked", side_effect=fake_connect), \
             patch.object(p, "_devices", return_value=[]):
            out = p.connect_cloud_device({"region": "Hong Kong", "android_version": ">=17", "task_id": "task-x"})

        self.assertEqual(attempts, ["PAD_A_STALE", "PAD_Z_LIVE"])
        self.assertEqual(out["device"]["id"], "PAD_Z_LIVE")
        self.assertNotIn("PAD_A_STALE", p.cloud_devices)
        self.assertEqual(p.vsphone_auth_error, "")

    def test_stealth_owner_matches_same_task_and_rejects_other_task(self):
        p = self.p
        self._register("PAD_STEALTH")
        p.leases["localhost:63831"] = {"task_id": "stealth-151-e4b469", "device_id": "PAD_STEALTH"}
        # A fresh stealth owner for the same task ref must reuse/replace its own lease.
        p._check_lease_conflict_locked("PAD_STEALTH", "stealth-151-abcdef")
        p._check_lease_conflict_locked("PAD_STEALTH", "151")
        # A different task must still be refused.
        with self.assertRaisesRegex(RuntimeError, "currently leased by task"):
            p._check_lease_conflict_locked("PAD_STEALTH", "stealth-152-abcdef")


if __name__ == "__main__":
    unittest.main()
