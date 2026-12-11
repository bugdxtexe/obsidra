"""IN-25 unit-ish checks for bridge.py (no database, no docker): the psql
invocation is captured and the SQL shape asserted."""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["INTERACTSH_BRIDGE_LOG"] = os.path.join(tempfile.mkdtemp(), "bridge.log")

import bridge  # noqa: E402


class FakeCompleted:
    def __init__(self, stdout="", stderr=""):
        self.stdout = stdout
        self.stderr = stderr


def capture_psql(stdout=""):
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        return FakeCompleted(stdout=stdout)

    return calls, fake_run


class TestPsqlParameterization(unittest.TestCase):
    def test_token_lookup_uses_psql_variable_not_interpolation(self):
        calls, fake = capture_psql(stdout="42")
        with mock.patch.object(bridge.subprocess, "run", fake):
            task = bridge.token_task("a" * 32)
        self.assertEqual(task, 42)
        args = calls[0]
        self.assertIn("token=" + "a" * 32, args)  # bound via -v
        sql = args[-1]
        self.assertIn(":'token'", sql)
        self.assertNotIn("a" * 32, sql)  # never interpolated into SQL text
        self.assertIn("obsidra-postgres-1", args)  # env-configurable default

    def test_insert_dedupes_on_content_not_received_at(self):
        calls, fake = capture_psql()
        with mock.patch.object(bridge.subprocess, "run", fake):
            bridge.insert_hit(
                "b" * 32, 7, "http", "GET", "example.com", "example.com/oob/x",
                "1.2.3.4", "curl", {"Host": "example.com"}, "2026-01-01T00:00:00Z")
        args = calls[0]
        sql = args[-1]
        self.assertIn("headers=:'headers_json'::jsonb", sql)
        self.assertIn("method=:'method'", sql)
        # The NOT EXISTS dedupe clause must not key on received_at.
        dedupe = sql.split("WHERE NOT EXISTS", 1)[1]
        self.assertNotIn("received_at", dedupe)
        joined = " ".join(args)
        self.assertIn("task_id=7", joined)

    def test_content_hash_is_content_sensitive_and_time_free(self):
        h1 = bridge.hit_content_hash("t", "http", "GET", "h", "/a", "r", "ua", {"Host": "h"})
        h2 = bridge.hit_content_hash("t", "http", "GET", "h", "/a", "r", "ua", {"Host": "h"})
        h3 = bridge.hit_content_hash("t", "http", "GET", "h", "/b", "r", "ua", {"Host": "h"})
        self.assertEqual(h1, h2)
        self.assertNotEqual(h1, h3)

    def test_dns_handle_extracts_token(self):
        token = "c" * 32
        with mock.patch.object(bridge, "token_task", return_value=9) as lookup, \
                mock.patch.object(bridge, "insert_hit") as insert:
            bridge.handle({
                "protocol": "dns", "timestamp": "2026-01-01T00:00:00Z",
                "full-id": f"{token}.oast.example.com", "q-type": "A",
            })
        lookup.assert_called_once_with(token)
        insert.assert_called_once()
        self.assertEqual(insert.call_args[0][2], "dns")


if __name__ == "__main__":
    unittest.main()
