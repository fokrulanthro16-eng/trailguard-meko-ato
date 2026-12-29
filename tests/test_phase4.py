"""Phase 4 verification suite: live smoke-test safety, redaction, README (stdlib unittest only).

No test reaches the network: subprocess runs install a socket/urlopen guard that
reports any attempt, and in-process live-path tests use a fake ``urlopen``.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.meko.client import MekoConfig  # noqa: E402

TOOL = REPO_ROOT / "tools" / "live_meko_smoke_test.py"
README = REPO_ROOT / "README.md"
REPORT_FILE = REPO_ROOT / "data" / "ab_benchmark_report.json"
ENV_FILE = REPO_ROOT / ".env"
UTF8_BOM = b"\xef\xbb\xbf"
FAKE_KEY = "mko_tkn_FAKEphase4TESTkey_0123456789abcdef"
MODE_A = "siloed_baseline"
MODE_B = "meko_shared_memory"

_spec = importlib.util.spec_from_file_location("trailguard_live_meko_smoke_test", TOOL)
smoke = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(smoke)

# Runs the tool in a child interpreter with every network entry point disabled.
NETWORK_GUARD = r"""
import runpy, socket, sys, urllib.request
def _blocked(*args, **kwargs):
    sys.stderr.write("NETWORK_ATTEMPT\n")
    sys.stderr.flush()
    raise OSError("network disabled by TrailGuard phase 4 test")
socket.socket.connect = _blocked
socket.socket.connect_ex = _blocked
socket.create_connection = _blocked
socket.getaddrinfo = _blocked
urllib.request.urlopen = _blocked
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def _clean_environ():
    env = {k: v for k, v in os.environ.items() if not k.startswith("MEKO_") and k != "DRY_RUN"}
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _run_guarded(*args):
    return subprocess.run([sys.executable, "-c", NETWORK_GUARD, str(TOOL), *args], cwd=str(REPO_ROOT),
                          env=_clean_environ(), capture_output=True, text=True, timeout=120)


def _write_env(path: Path, key: str = FAKE_KEY, raw: str = "", confirmed: str = "") -> None:
    text = ("MEKO_API_KEY=%s\nMEKO_API_BASE=https://api.mekodata.ai/api/v1\nMEKO_MCP_URL=https://mcp.mekodata.ai/mcp\n"
            "MEKO_RAW_DATAPACK_ID=%s\nMEKO_CONFIRMED_DATAPACK_ID=%s\nDRY_RUN=true\n" % (key, raw, confirmed))
    path.write_bytes(text.encode("utf-8"))


# --------------------------------------------------------------------------- fake Meko endpoint
class _FakeResponse:
    def __init__(self, payload, headers=None):
        self._body = json.dumps(payload).encode("utf-8")
        self.headers = headers or {}

    def read(self, *args):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeMeko:
    """In-process stand-in for api.mekodata.ai + mcp.mekodata.ai (no sockets)."""

    def __init__(self, fail_initialize_with=None):
        self.requests = []
        self.memories = {}
        self.fail_initialize_with = fail_initialize_with

    def __call__(self, req, timeout=None):
        auth = req.get_header("Authorization")
        self.requests.append((req.get_method(), req.full_url))
        if auth != "Bearer " + FAKE_KEY:
            raise AssertionError("client did not send the configured bearer token")
        if req.get_method() == "GET" and req.full_url.endswith("/datapacks"):
            return _FakeResponse({"data": [
                {"datapack_name": "ato-raw-signals", "datapack_id": "dp_raw_0001"},
                {"datapack_name": "ato-confirmed-patterns", "datapack_id": "dp_conf_0002"},
                {"datapack_name": "unrelated", "datapack_id": "dp_other"},
            ]})
        body = json.loads(req.data.decode("utf-8"))
        if body["method"] == "initialize":
            if self.fail_initialize_with is not None:
                status, text = self.fail_initialize_with
                raise urllib.error.HTTPError(req.full_url, status, "error", {}, io.BytesIO(text.encode("utf-8")))
            return _FakeResponse({"jsonrpc": "2.0", "id": body["id"], "result": {"protocolVersion": "2025-03-26"}},
                                 {"Mcp-Session-Id": "sess-phase4"})
        if req.get_header("Mcp-session-id") != "sess-phase4":
            raise AssertionError("MCP session id not propagated")
        name = body["params"]["name"]
        args = body["params"]["arguments"]
        store = self.memories.setdefault(args["datapack_id"], [])
        if name == "memory_add":
            store.append(args["text"])
            result = {"content": [{"type": "text", "text": json.dumps({"status": "stored"})}]}
        elif name == "memory_search":
            result = {"structuredContent": {"results": [{"memory": t} for t in store]}}
        else:
            raise AssertionError("unexpected MCP tool %s" % name)
        return _FakeResponse({"jsonrpc": "2.0", "id": body["id"], "result": result})


def _no_socket(*args, **kwargs):
    raise AssertionError("real socket connection attempted during phase 4 tests")


class TestPhase4SmokeTool(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.dir = Path(self.tmp.name)
        self.env = self.dir / ".env"
        self.proof = self.dir / "live_meko_smoke_proof.json"
        self.real_env_bytes = ENV_FILE.read_bytes() if ENV_FILE.exists() else None
        self.env_patch = mock.patch.dict(os.environ, {}, clear=False)
        self.env_patch.start()
        for key in [k for k in os.environ if k.startswith("MEKO_") or k == "DRY_RUN"]:
            del os.environ[key]
        self.socket_patch = mock.patch.object(socket.socket, "connect", _no_socket)
        self.socket_patch.start()

    def tearDown(self):
        self.socket_patch.stop()
        self.env_patch.stop()
        self.tmp.cleanup()
        if self.real_env_bytes is not None:
            self.assertEqual(ENV_FILE.read_bytes(), self.real_env_bytes, "repository .env was modified")

    def _main(self, *argv, fake=None):
        out = io.StringIO()
        target = fake if fake is not None else mock.Mock(side_effect=AssertionError("urlopen called"))
        with mock.patch("urllib.request.urlopen", target) as patched, contextlib.redirect_stdout(out):
            code = smoke.main(list(argv))
        return code, out.getvalue(), patched

    # 1. preview: zero network, exit 0 -------------------------------------
    def test_01_preview_without_confirm_live_is_offline(self):
        _write_env(self.env)
        proc = _run_guarded("--env", str(self.env), "--proof", str(self.proof))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("NETWORK_ATTEMPT", proc.stderr)
        self.assertIn("DRY-RUN PREVIEW", proc.stdout)
        self.assertIn("live_api_calls_used=0", proc.stdout)
        self.assertIn("tools/call memory_add -> ato-raw-signals", proc.stdout)
        self.assertNotIn(FAKE_KEY, proc.stdout + proc.stderr)
        self.assertFalse(self.proof.exists(), "preview must not write a proof")

        # default repository .env, default proof path: still offline, nothing written
        default_proof = REPO_ROOT / "data" / "live_meko_smoke_proof.json"
        before = default_proof.read_bytes() if default_proof.exists() else None
        proc = _run_guarded()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("NETWORK_ATTEMPT", proc.stderr)
        self.assertEqual(default_proof.read_bytes() if default_proof.exists() else None, before)
        real_key = MekoConfig.from_env(ENV_FILE).api_key.strip()
        if real_key:
            self.assertNotIn(real_key, proc.stdout + proc.stderr)

        code, out, urlopen = self._main("--env", str(self.env), "--proof", str(self.proof))
        self.assertEqual(code, 0)
        urlopen.assert_not_called()

    # 2. quota cap ------------------------------------------------------------
    def test_02_max_calls_above_hard_cap_rejected_before_network(self):
        _write_env(self.env, raw="dp_raw_0001", confirmed="dp_conf_0002")
        for bad in ("50", "13", "0", "-1", "abc"):
            proc = _run_guarded("--confirm-live", "--max-calls", bad, "--env", str(self.env),
                                "--proof", str(self.proof))
            self.assertEqual(proc.returncode, 2, bad)
            self.assertNotIn("NETWORK_ATTEMPT", proc.stderr)
            self.assertIn("--max-calls", proc.stderr)
            self.assertNotIn("LIVE RUN", proc.stdout)
        self.assertIn("between 1 and 12", _run_guarded("--max-calls", "50").stderr)
        self.assertFalse(self.proof.exists())

        parser = smoke.build_parser()
        self.assertEqual(parser.parse_args([]).max_calls, 8)
        self.assertEqual(parser.parse_args(["--max-calls", "12"]).max_calls, 12)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            parser.parse_args(["--max-calls", "50"])
        self.assertEqual(ctx.exception.code, 2)

    def test_03_cap_smaller_than_round_trip_refused_before_network(self):
        _write_env(self.env)  # ids missing -> 7 planned calls
        code, out, urlopen = self._main("--confirm-live", "--max-calls", "6", "--env", str(self.env),
                                        "--proof", str(self.proof))
        self.assertEqual(code, 2)
        self.assertIn("REFUSED", out)
        urlopen.assert_not_called()
        self.assertFalse(self.proof.exists())

        _write_env(self.env, key="REPLACE_WITH_YOUR_MEKO_KEY", raw="a", confirmed="b")
        code, out, urlopen = self._main("--confirm-live", "--env", str(self.env), "--proof", str(self.proof))
        self.assertEqual(code, 2)
        urlopen.assert_not_called()

    # 3. redaction ------------------------------------------------------------
    def test_04_redaction_helper(self):
        record = {
            "detail": "HTTP 401: token %s rejected" % FAKE_KEY,
            "headers": {"Authorization": "Bearer " + FAKE_KEY, "User-Agent": "trailguard-dev/1.0"},
            "MEKO_API_KEY": FAKE_KEY,
            "nested": [("echo", "Bearer abc.def-123"), {"x": "other mko_tkn_SOMEOTHERkey1234"}],
            "count": 3,
        }
        clean = smoke.redact(record, [FAKE_KEY])
        text = json.dumps(clean)
        self.assertNotIn(FAKE_KEY, text)
        self.assertNotIn("mko_tkn_", text)
        self.assertNotIn("abc.def-123", text)
        self.assertEqual(clean["headers"]["Authorization"], smoke.REDACTED)
        self.assertEqual(clean["MEKO_API_KEY"], smoke.REDACTED)
        self.assertEqual(clean["headers"]["User-Agent"], "trailguard-dev/1.0")
        self.assertEqual(clean["count"], 3)
        self.assertEqual(record["MEKO_API_KEY"], FAKE_KEY, "redact must not mutate its input")
        with self.assertRaises(RuntimeError):
            smoke.assert_no_secrets("leak " + FAKE_KEY, [FAKE_KEY])
        with self.assertRaises(RuntimeError):
            smoke.assert_no_secrets("leak mko_tkn_abcdefghijkl", [])
        smoke.assert_no_secrets(text, [FAKE_KEY])

        log = smoke.SafeLog([FAKE_KEY])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            log("calling with Bearer %s" % FAKE_KEY)
        self.assertNotIn(FAKE_KEY, out.getvalue())
        self.assertNotIn(FAKE_KEY, "".join(log.lines))

    def test_05_live_round_trip_with_fake_endpoint_writes_redacted_proof(self):
        _write_env(self.env)  # datapack ids resolved in memory via GET /datapacks
        env_before = self.env.read_bytes()
        fake = FakeMeko()
        code, out, _ = self._main("--confirm-live", "--env", str(self.env), "--proof", str(self.proof), fake=fake)
        self.assertEqual(code, 0, out)
        self.assertEqual(self.env.read_bytes(), env_before, ".env must not be modified")
        self.assertEqual(len(fake.requests), 7)
        self.assertEqual(fake.requests[0], ("GET", "https://api.mekodata.ai/api/v1/datapacks"))

        raw = self.proof.read_bytes()
        self.assertFalse(raw.startswith(UTF8_BOM))
        self.assertNotIn(b"\r", raw)
        text = raw.decode("ascii")
        self.assertNotIn(FAKE_KEY, text)
        self.assertNotIn("mko_tkn_", text)
        self.assertNotIn(FAKE_KEY, out)
        proof = json.loads(text)
        self.assertEqual(proof["overall_status"], "pass")
        self.assertEqual(proof["live_api_calls_used"], 7)
        self.assertLessEqual(proof["live_api_calls_used"], proof["max_calls"])
        self.assertEqual(proof["datapacks"]["ato-raw-signals"], "dp_raw_0001")
        self.assertEqual(proof["datapacks"]["ato-confirmed-patterns"], "dp_conf_0002")
        self.assertEqual(proof["datapacks"]["resolved_via"], "GET /datapacks")
        self.assertEqual([s["step"] for s in proof["steps"]],
                         ["resolve_datapacks", "write_raw_signal_login", "write_raw_signal_device",
                          "query_raw_signals", "promote_confirmed_pattern", "query_confirmed_patterns"])
        self.assertTrue(all(s["status"] == "ok" for s in proof["steps"]))
        self.assertIs(proof["env_file_unchanged"], True)
        self.assertIs(proof["contains_credentials"], False)
        self.assertTrue(proof["timestamp_utc"])
        self.assertEqual(proof["proof_sha256"], smoke.proof_payload_sha256(proof))

    def test_06_http_error_reported_with_redacted_body_and_stops(self):
        _write_env(self.env, raw="dp_raw_0001", confirmed="dp_conf_0002")
        fake = FakeMeko(fail_initialize_with=(401, '{"error":"invalid token %s","hint":"Bearer %s"}'
                                                   % (FAKE_KEY, FAKE_KEY)))
        code, out, _ = self._main("--confirm-live", "--env", str(self.env), "--proof", str(self.proof), fake=fake)
        self.assertEqual(code, 1)
        self.assertEqual(len(fake.requests), 1, "must stop after the first failure to preserve quota")
        self.assertIn("HTTP 401", out)
        self.assertIn("response body (redacted)", out)
        self.assertIn(smoke.REDACTED, out)
        self.assertNotIn(FAKE_KEY, out)
        text = self.proof.read_text(encoding="ascii")
        self.assertNotIn(FAKE_KEY, text)
        proof = json.loads(text)
        self.assertEqual(proof["overall_status"], "fail")
        self.assertEqual(proof["live_api_calls_used"], 1)
        first = proof["steps"][0]
        self.assertEqual((first["step"], first["status"], first["http_status"]),
                         ("write_raw_signal_login", "http_error", 401))
        self.assertIn("invalid token", first["error_body"])
        self.assertEqual({s["status"] for s in proof["steps"][1:]}, {"skipped"})

    def test_07_tool_file_hygiene(self):
        raw = TOOL.read_bytes()
        self.assertFalse(raw.startswith(UTF8_BOM))
        self.assertNotIn(b"\r", raw)
        raw.decode("ascii")


# --------------------------------------------------------------------------- README
def _fmt(key, value):
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float) and key.startswith("usd_"):
        return "{:,.2f}".format(value)
    if isinstance(value, float):
        return "%.2f" % value
    return str(value)


class TestPhase4Readme(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not REPORT_FILE.exists():
            raise AssertionError("%s missing: run python -m backend.app.benchmark.ab_runner" % REPORT_FILE)
        cls.report = json.loads(REPORT_FILE.read_text(encoding="utf-8"))
        cls.raw = README.read_bytes()
        cls.text = cls.raw.decode("ascii")
        cls.rows = {}
        for line in cls.text.split("\n"):
            m = re.match(r"^\| `([a-z0-9_]+)`[^|]*\|(.*)\|\s*$", line)
            if m:
                cls.rows[m.group(1)] = [c.strip() for c in m.group(2).split("|")]

    def test_08_readme_encoding(self):
        self.assertTrue(README.is_file())
        self.assertFalse(self.raw.startswith(UTF8_BOM))
        self.assertNotIn(b"\r", self.raw)
        self.assertTrue(all(b < 128 for b in self.raw))
        key = MekoConfig.from_env(ENV_FILE).api_key.strip()
        if key and key != "REPLACE_WITH_YOUR_MEKO_KEY":
            self.assertNotIn(key, self.text)

    def test_09_readme_benchmark_table_matches_report(self):
        a = self.report["modes"][MODE_A]
        b = self.report["modes"][MODE_B]
        delta = self.report["delta_b_minus_a"]
        keys = ("total_campaigns", "campaigns_stopped_pre_takeover", "takeovers_completed_step5", "usd_at_risk_total",
                "usd_prevented", "usd_lost", "mean_detection_step_all", "mean_detection_step_repeat_rings",
                "step1_ring_interceptions", "false_positives_total", "false_positives_hard_negatives",
                "benign_block_rate_pct", "audit_receipt_count", "audit_chain_valid")
        for key in keys:
            self.assertIn(key, self.rows, key)
            cells = self.rows[key]
            self.assertEqual(cells[0], _fmt(key, a[key]), key)
            self.assertEqual(cells[1], _fmt(key, b[key]), key)
            if delta.get(key) is not None:
                self.assertAlmostEqual(float(cells[2].replace(",", "").replace("+", "")), delta[key], delta=0.006,
                                       msg=key)
        for key in ("pattern_promotions", "live_api_calls"):
            self.assertEqual(self.rows[key][:2], [str(a["meko_telemetry"][key]), str(b["meko_telemetry"][key])])
        self.assertEqual(self.rows["live_api_calls"][:2], ["0", "0"])
        self.assertIn(self.report["dataset"]["sha256"], self.text)
        self.assertIn(a["final_receipt_sha256"], self.text)
        self.assertIn(b["final_receipt_sha256"], self.text)

    def test_10_readme_sections(self):
        for needle in ("ato-raw-signals", "ato-confirmed-patterns", "LoginAgent", "Orchestrator", "SHA-256",
                       "python backend/app/benchmark/generator.py", "python -m backend.app.benchmark.ab_runner",
                       "python -m backend.app.server --port 8765", "127.0.0.1:8765",
                       "python -m unittest discover -s tests -v",
                       "python tools/live_meko_smoke_test.py --confirm-live", "DRY_RUN=true", "QuotaGuardError",
                       "git-ignored", "Zero external dependencies"):
            self.assertIn(needle, self.text)


if __name__ == "__main__":
    unittest.main()
