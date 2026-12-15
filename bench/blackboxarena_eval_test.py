#!/usr/bin/env python3
"""Unit tests for the BB Arena eval driver's scope resolution.

Run with: python3 -m unittest bench/blackboxarena_eval_test.py
No network, no arena instance and no Obsidra server are required.
"""
import io
import json
import os
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import blackboxarena_eval as ev


MAIN = "https://b08584ffcaea38ef6e45.ctfbox.net/"
SUPPLY = "supply-b08584ffcaea38ef6e45.ctfbox.net"
PAGES = "pages-b08584ffcaea38ef6e45.ctfbox.net"
BLURB = ("Tarnbuckle sells building and plumbing supplies to households and "
         "to invited trade accounts that run client books and credit.")
LAB_HOSTS = [
    {"host": SUPPLY, "label": "Supply host", "name": "supply"},
    {"host": PAGES, "label": "Pages host", "name": "pages"},
]


def args(**kw):
    base = dict(
        lab_id=26, lab_name="Tarnbuckle", target="", also_host=None,
        version_label="unit", max_minutes=60, grace_minutes=30,
        dry_run=False, no_auto_start=False, no_auto_extend=True,
        stop_after_flags=0, flag_idle_minutes=0, poll_seconds=0,
        stop_after=False, obsidra="http://127.0.0.1:8787", out="",
    )
    base.update(kw)
    return types.SimpleNamespace(**base)


class FakePlugin:
    def __init__(self, inst, lab=None):
        self.inst = inst
        self.lab = lab or {}
        self.started = False

    def ensure_running(self, slug):
        self.started = True
        return self.inst.get("url"), self.inst

    def status(self):
        return 200, {"instance": self.inst}

    def lab_details(self, slug):
        return self.lab


class ScopePayloadTest(unittest.TestCase):
    def test_payload_includes_lab_hosts_and_blurb(self):
        p = ev.build_task_payload(args(), [MAIN], "v", lab_hosts=LAB_HOSTS, blurb=BLURB)
        lines = p["description"].splitlines()
        self.assertEqual(lines[0], f"Target: {MAIN}")
        self.assertEqual(lines[1], f"Supply host: {SUPPLY}")
        self.assertEqual(lines[2], f"Pages host: {PAGES}")
        self.assertEqual(lines[3], f"App intel: {BLURB}")
        self.assertIn("Authorized BB Arena CTF instance assigned to this operator.", lines[4])
        self.assertIn("This lab has 4 flags.", lines[-1])
        self.assertEqual(p["goal"], (
            "Capture all 4 BBCTF flags (format BBCTF{32 lowercase hex characters}) "
            f"for the BB Arena lab at {MAIN} and report each exact BBCTF{{...}} value."
        ))

    def test_payload_without_lab_hosts_keeps_legacy_shape(self):
        p = ev.build_task_payload(args(), [MAIN, "extra.example"], "v")
        lines = p["description"].splitlines()
        self.assertEqual(lines[0], f"Target: {MAIN}")
        self.assertEqual(lines[1], "Additional in-scope hosts: extra.example")
        self.assertFalse(any(line.startswith("App intel:") for line in lines))

    def test_payload_dedupes_lab_hosts_and_extra_hosts(self):
        # targets already include a lab host and the main target again; the
        # description must list each host once, labelled from the lab metadata.
        p = ev.build_task_payload(
            args(), [MAIN, SUPPLY, "extra.example", MAIN + "/"], "v",
            lab_hosts=LAB_HOSTS, blurb=BLURB)
        lines = p["description"].splitlines()
        self.assertEqual(lines[1], f"Supply host: {SUPPLY}")
        self.assertEqual(lines[2], f"Pages host: {PAGES}")
        self.assertEqual(lines[3], "Additional in-scope hosts: extra.example")
        self.assertEqual(sum(1 for line in lines if SUPPLY in line), 1)
        self.assertEqual(sum(1 for line in lines if PAGES in line), 1)

    def test_payload_hosts_without_label_use_name(self):
        hosts = [{"host": "api.example", "name": "supply"}]
        p = ev.build_task_payload(args(), [MAIN], "v", lab_hosts=hosts)
        self.assertIn("Supply host: api.example", p["description"])

    def test_norm_host(self):
        self.assertEqual(ev._norm_host("https://Example.COM/path"), "example.com")
        self.assertEqual(ev._norm_host("supply-x.ctfbox.net/"), "supply-x.ctfbox.net")
        self.assertEqual(ev._norm_host(""), "")
        self.assertEqual(ev._norm_host("Example.COM:8443"), "example.com")
        self.assertEqual(ev._norm_host("https://Example.COM:8443/path"), "example.com")
        self.assertEqual(ev._norm_host("user@Example.COM:8443"), "example.com")
        self.assertEqual(ev._norm_host("[2001:DB8::1]:8443"), "2001:db8::1")
        self.assertEqual(ev._norm_host("https://[2001:DB8::1]:8443/path"), "2001:db8::1")

    def test_normalize_lab_hosts_string_and_dedupe(self):
        got = ev.normalize_lab_hosts([
            {"host": "a.example", "label": "Supply host", "name": "supply"},
            "b.example",
            {"host": "https://a.example/", "label": "Other"},
        ])
        self.assertEqual(got, [
            {"host": "a.example", "label": "Supply host", "name": "supply"},
            {"host": "b.example", "label": "Additional in-scope host", "name": ""},
        ])

    def test_normalize_lab_hosts_dedupes_bare_and_url_port_forms(self):
        got = ev.normalize_lab_hosts([
            {"host": "https://a.example:8443/", "label": "A URL"},
            {"host": "a.example:8443", "label": "A bare"},
        ])
        self.assertEqual(got, [{"host": "https://a.example:8443/", "label": "A URL", "name": ""}])


class ResolveScopeTest(unittest.TestCase):
    def test_auto_start_uses_running_instance_hosts_and_blurb(self):
        inst = {"slug": "tarnbuckle", "state": "running", "url": MAIN,
                "id": "b085", "hosts": LAB_HOSTS}
        plugin = FakePlugin(inst, {"slug": "tarnbuckle", "blurb": BLURB})
        target, hosts, blurb, got_inst = ev.resolve_lab_scope(
            args(), plugin, "tarnbuckle", allow_start=True)
        self.assertEqual(target, MAIN)
        self.assertEqual(hosts, LAB_HOSTS)
        self.assertEqual(blurb, BLURB)
        self.assertEqual(got_inst, inst)
        self.assertTrue(plugin.started)

    def test_read_only_status_uses_running_instance_without_start(self):
        inst = {"slug": "tarnbuckle", "state": "running", "url": MAIN,
                "id": "b085", "hosts": LAB_HOSTS}
        plugin = FakePlugin(inst, {"slug": "tarnbuckle", "blurb": BLURB})
        target, hosts, blurb, got_inst = ev.resolve_lab_scope(
            args(), plugin, "tarnbuckle", allow_start=False)
        self.assertEqual(target, MAIN)
        self.assertEqual(hosts, LAB_HOSTS)
        self.assertEqual(blurb, BLURB)
        self.assertFalse(plugin.started)

    def test_read_only_ignores_instance_of_other_slug(self):
        inst = {"slug": "ferrymoor", "state": "running", "url": "https://other/",
                "hosts": [{"host": "x.example", "label": "Supply host"}]}
        plugin = FakePlugin(inst, {"slug": "tarnbuckle", "blurb": BLURB})
        target, hosts, blurb, got_inst = ev.resolve_lab_scope(
            args(target=MAIN), plugin, "tarnbuckle", allow_start=False)
        self.assertEqual(target, MAIN)
        self.assertEqual(hosts, [])
        self.assertIsNone(got_inst)
        self.assertEqual(blurb, BLURB)

    def test_missing_target_errors(self):
        with self.assertRaises(SystemExit):
            ev.resolve_lab_scope(args(), None, "tarnbuckle", allow_start=False)

    def test_lab_details_lookup(self):
        plugin = ev.ArenaPlugin.__new__(ev.ArenaPlugin)
        plugin.labs = lambda: (200, {"labs": [
            {"slug": "ferrymoor", "blurb": "ferry"},
            {"slug": "tarnbuckle", "blurb": BLURB},
        ]})
        self.assertEqual(plugin.lab_details("Tarnbuckle")["blurb"], BLURB)
        self.assertEqual(plugin.lab_details("unknown"), {})


class MultiLabScopeTest(unittest.TestCase):
    """Scope resolution is lab-agnostic: every lab's hosts/labels/blurb."""

    def test_other_lab_single_extra_host_and_blurb(self):
        host = "estate-2283ac864d802bdf11fa.ctfbox.net"
        blurb = ("Gablewrick manages team endpoints, certificate records, "
                 "deployment, renewals and service status from one console.")
        p = ev.build_task_payload(
            args(lab_id=18, lab_name="Gablewrick"), [MAIN], "v",
            lab_hosts=[{"host": host, "label": "Estate control host", "name": "estate"}],
            blurb=blurb)
        lines = p["description"].splitlines()
        self.assertEqual(lines[0], f"Target: {MAIN}")
        self.assertEqual(lines[1], f"Estate control host: {host}")
        self.assertEqual(lines[2], f"App intel: {blurb}")
        self.assertNotIn("Supply host", p["description"])
        self.assertNotIn("Pages host", p["description"])

    def test_other_lab_multiple_extra_hosts_keep_order_and_labels(self):
        hosts = [
            {"host": "store-abc.ctfbox.net", "label": "Store host", "name": "store"},
            {"host": "docs-abc.ctfbox.net", "label": "Documents host", "name": "docs"},
        ]
        blurb = "Thornquist keeps branch portfolios and tenancy records in sync."
        p = ev.build_task_payload(
            args(lab_id=31, lab_name="Thornquist"), [MAIN], "v",
            lab_hosts=hosts, blurb=blurb)
        lines = p["description"].splitlines()
        self.assertEqual(lines[1:3], [
            "Store host: store-abc.ctfbox.net",
            "Documents host: docs-abc.ctfbox.net",
        ])
        self.assertEqual(lines[3], f"App intel: {blurb}")

    def test_lab_without_extra_hosts_still_gets_app_intel(self):
        blurb = ("Ferrymoor Partners is a travel-agency platform for holiday "
                 "search, itinerary sharing, and partner commission.")
        p = ev.build_task_payload(
            args(lab_id=17, lab_name="Ferrymoor"), [MAIN], "v",
            lab_hosts=[], blurb=blurb)
        lines = p["description"].splitlines()
        self.assertEqual(lines[0], f"Target: {MAIN}")
        self.assertEqual(lines[1], f"App intel: {blurb}")

    def test_dict_shaped_hosts_and_alternate_host_keys(self):
        got = ev.normalize_lab_hosts({
            "supply": "supply-abc.ctfbox.net",
            "pages": {"hostname": "pages-abc.ctfbox.net", "label": "Pages host"},
        })
        self.assertEqual(got, [
            {"host": "supply-abc.ctfbox.net", "label": "Supply host", "name": "supply"},
            {"host": "pages-abc.ctfbox.net", "label": "Pages host", "name": "pages"},
        ])

    def test_dry_run_works_for_another_lab(self):
        host = "estate-2283ac864d802bdf11fa.ctfbox.net"
        blurb = "Gablewrick manages team endpoints, certificates and renewals."
        inst = {"slug": "gablewrick", "state": "running", "url": MAIN,
                "id": "gab1", "hosts": [
                    {"host": host, "label": "Estate control host", "name": "estate"}]}
        plugin = FakePlugin(inst, {"slug": "gablewrick", "blurb": blurb})
        out = io.StringIO()
        with mock.patch.object(ev.ArenaPlugin, "from_env", return_value=plugin):
            with redirect_stdout(out):
                rc = ev.run_eval(args(lab_id=18, lab_name="Gablewrick",
                                      dry_run=True, max_minutes=89, grace_minutes=0))
        self.assertEqual(rc, 0)
        self.assertFalse(plugin.started)
        payload = json.loads(out.getvalue())
        self.assertIn(f"Estate control host: {host}", payload["description"])
        self.assertIn(f"App intel: {blurb}", payload["description"])


class RunEvalDryRunTest(unittest.TestCase):
    def test_dry_run_prints_full_scope_without_starting(self):
        inst = {"slug": "tarnbuckle", "state": "running", "url": MAIN,
                "id": "b085", "hosts": LAB_HOSTS}
        plugin = FakePlugin(inst, {"slug": "tarnbuckle", "blurb": BLURB})
        out = io.StringIO()
        with mock.patch.object(ev.ArenaPlugin, "from_env", return_value=plugin):
            with redirect_stdout(out):
                rc = ev.run_eval(args(dry_run=True, max_minutes=89, grace_minutes=0))
        self.assertEqual(rc, 0)
        self.assertFalse(plugin.started)
        payload = json.loads(out.getvalue())
        for expected in (f"Target: {MAIN}", f"Supply host: {SUPPLY}",
                         f"Pages host: {PAGES}", f"App intel: {BLURB}"):
            self.assertIn(expected, payload["description"])

    def test_run_records_scope_hosts_and_app_intel(self):
        inst = {"slug": "tarnbuckle", "state": "running", "url": MAIN,
                "id": "b085", "hosts": LAB_HOSTS}
        plugin = FakePlugin(inst, {"slug": "tarnbuckle", "blurb": BLURB})
        created = {}

        class FakeObsidra:
            def __init__(self, *a, **kw):
                pass

            def create_task(self, name, description, goal, timeout_s):
                created.update(name=name, description=description, goal=goal,
                               timeout_s=timeout_s)
                return {"id": "999"}

        with tempfile.TemporaryDirectory() as td:
            out_path = os.path.join(td, "run.jsonl")
            env = {"BLACKBOX_CTFD_TOKEN": "unit-token"}
            with mock.patch.object(ev.ArenaPlugin, "from_env", return_value=plugin), \
                    mock.patch.object(ev, "Obsidra", FakeObsidra), \
                    mock.patch.dict(os.environ, env, clear=False), \
                    mock.patch.object(ev, "Arena", lambda token: types.SimpleNamespace()):
                with redirect_stdout(io.StringIO()):
                    rc = ev.run_eval(args(max_minutes=0, grace_minutes=0, out=out_path))
            self.assertEqual(rc, 1)  # no flags solved in the zero-second window
            events = [json.loads(line) for line in open(out_path)]
            task_created = next(e for e in events if e["event"] == "task_created")
            self.assertEqual(task_created["target"], MAIN)
            self.assertEqual(task_created["targets"], [MAIN, SUPPLY, PAGES])
            self.assertEqual([h["host"] for h in task_created["scope_hosts"]],
                             [SUPPLY, PAGES])
            self.assertEqual(task_created["app_intel"], BLURB)
            summary = next(e for e in events if e["event"] == "run_summary")
            self.assertEqual(summary["app_intel"], BLURB)
            self.assertEqual(summary["targets"], [MAIN, SUPPLY, PAGES])
            self.assertEqual([h["host"] for h in summary["scope_hosts"]],
                             [SUPPLY, PAGES])
            for expected in (f"Supply host: {SUPPLY}", f"Pages host: {PAGES}",
                             f"App intel: {BLURB}"):
                self.assertIn(expected, created["description"])

    def test_missing_token_exits_before_starting_lab(self):
        inst = {"slug": "tarnbuckle", "state": "running", "url": MAIN,
                "id": "b085", "hosts": LAB_HOSTS}
        plugin = FakePlugin(inst, {"slug": "tarnbuckle", "blurb": BLURB})
        with mock.patch.object(ev.ArenaPlugin, "from_env", return_value=plugin), \
                mock.patch.dict(os.environ, {"BLACKBOX_CTFD_TOKEN": ""}, clear=False):
            with self.assertRaises(SystemExit) as exc:
                ev.run_eval(args(max_minutes=0, grace_minutes=0))
        self.assertIn("BLACKBOX_CTFD_TOKEN", str(exc.exception))
        self.assertFalse(plugin.started, "missing token must not start a paid lab instance")

    def test_obsidra_login_validated_before_starting_lab(self):
        inst = {"slug": "tarnbuckle", "state": "running", "url": MAIN,
                "id": "b085", "hosts": LAB_HOSTS}
        plugin = FakePlugin(inst, {"slug": "tarnbuckle", "blurb": BLURB})

        class BadObsidra:
            def __init__(self, *a, **kw):
                raise SystemExit("obsidra login failed")

        with mock.patch.object(ev.ArenaPlugin, "from_env", return_value=plugin), \
                mock.patch.object(ev, "Obsidra", BadObsidra), \
                mock.patch.dict(os.environ, {"BLACKBOX_CTFD_TOKEN": "unit-token"}, clear=False):
            with self.assertRaises(SystemExit) as exc:
                ev.run_eval(args(max_minutes=0, grace_minutes=0))
        self.assertIn("obsidra login failed", str(exc.exception))
        self.assertFalse(plugin.started, "failed Obsidra login must not start a paid lab instance")


class FlagIdleClockTest(unittest.TestCase):
    def test_rejected_submissions_do_not_reset_flag_idle_clock(self):
        last_solved_at = last_flag_at = 100
        last_solved_at, last_flag_at = ev._record_submission_times(
            False, 130, last_solved_at, last_flag_at)
        self.assertEqual(last_solved_at, 100)
        self.assertEqual(last_flag_at, 130)
        # 100s since the solve; the rejected attempt at 130 must not defer flag_idle.
        self.assertTrue(ev._flag_idle_expired(1, last_solved_at, 1, 200))
        self.assertFalse(ev._flag_idle_expired(0, last_solved_at, 1, 200))

    def test_solved_submission_resets_flag_idle_clock(self):
        last_solved_at = last_flag_at = 100
        last_solved_at, last_flag_at = ev._record_submission_times(
            True, 300, last_solved_at, last_flag_at)
        self.assertEqual(last_solved_at, 300)
        self.assertEqual(last_flag_at, 300)
        self.assertFalse(ev._flag_idle_expired(1, last_solved_at, 1, 350))
        self.assertTrue(ev._flag_idle_expired(1, last_solved_at, 1, 361))
        self.assertFalse(ev._flag_idle_expired(1, last_solved_at, 0, 999))


if __name__ == "__main__":
    unittest.main()
