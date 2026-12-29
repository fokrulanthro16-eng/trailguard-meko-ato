"""Phase 3 verification suite: HTTP API server + 3D dashboard (stdlib unittest only).

A real ``ThreadingHTTPServer`` is started on an ephemeral loopback port. For the
whole module ``urllib.request.urlopen`` is disabled and every attempt to open
``events_2000.jsonl`` is recorded, so the tests prove the server is offline and
serves only precomputed artifacts.
"""

from __future__ import annotations

import builtins
import http.client
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.db.audit_store import AuditStore  # noqa: E402
from app.meko.client import MekoConfig  # noqa: E402
from app.server import (  # noqa: E402
    MODE_MEKO,
    MODE_SILOED,
    TrailGuardApp,
    build_graph,
    create_server,
    main as server_main,
)

DATA_DIR = REPO_ROOT / "data"
SUMMARY_FILE = DATA_DIR / "dataset_summary.json"
REPORT_FILE = DATA_DIR / "ab_benchmark_report.json"
AUDIT_DB = DATA_DIR / "trailguard_audit.db"
FRONTEND_INDEX = REPO_ROOT / "frontend" / "index.html"
SERVER_FILE = BACKEND_DIR / "app" / "server.py"
EVENTS_FILENAME = "events_2000.jsonl"
RUNNER_HINT = "run: python -m backend.app.benchmark.ab_runner"

# --------------------------------------------------------------------------- module guards
_REAL_OPEN = io.open
EVENTS_OPEN_ATTEMPTS = []
_PATCHES = []


def _guarded_open(file, *args, **kwargs):
    if isinstance(file, (str, os.PathLike)) and Path(os.fspath(file)).name == EVENTS_FILENAME:
        EVENTS_OPEN_ATTEMPTS.append(os.fspath(file))
    return _REAL_OPEN(file, *args, **kwargs)


def _no_network(*args, **kwargs):
    raise AssertionError("network access attempted during Phase 3 tests")


def setUpModule():
    EVENTS_OPEN_ATTEMPTS.clear()
    _PATCHES[:] = [
        mock.patch("urllib.request.urlopen", side_effect=_no_network),
        mock.patch.object(io, "open", _guarded_open),
        mock.patch.object(builtins, "open", _guarded_open),
    ]
    for p in _PATCHES:
        p.start()


def tearDownModule():
    for p in reversed(_PATCHES):
        p.stop()


# --------------------------------------------------------------------------- helpers
def _start(app):
    server = create_server("127.0.0.1", 0, app, quiet=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return server, thread


def _stop(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _request(port, path, method="GET"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
    finally:
        conn.close()


def _json(port, path, method="GET"):
    status, headers, body = _request(port, path, method)
    return status, headers, json.loads(body.decode("utf-8")) if body else None


def _read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- live repo artifacts
class TestPhase3Server(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for f in (SUMMARY_FILE, REPORT_FILE, AUDIT_DB, FRONTEND_INDEX):
            if not f.exists():
                raise AssertionError("%s missing; %s first" % (f, RUNNER_HINT))
        cls.summary = _read_json(SUMMARY_FILE)
        cls.report = _read_json(REPORT_FILE)
        cls.server, cls.thread = _start(TrailGuardApp())
        cls.port = cls.server.server_address[1]
        cls.bodies = []

    @classmethod
    def tearDownClass(cls):
        _stop(cls.server, cls.thread)

    def get(self, path, method="GET"):
        status, headers, body = _request(self.port, path, method)
        self.bodies.append(body)
        return status, headers, body

    def get_json(self, path, method="GET"):
        status, headers, body = self.get(path, method)
        self.assertTrue(headers.get("content-type", "").startswith("application/json"), path)
        return status, headers, json.loads(body.decode("utf-8"))

    # 1. /api/health ---------------------------------------------------------
    def test_01_health(self):
        status, headers, h = self.get_json("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(h["status"], "ok")
        self.assertIs(h["dry_run"], True)
        self.assertEqual(h["server_live_api_calls"], 0)
        self.assertEqual(h["benchmark_live_api_calls"], 0)
        self.assertEqual(h["dataset_sha256"], self.summary["dataset_sha256"])
        self.assertIs(h["report_matches_dataset"], True)
        self.assertTrue(all(h["artifacts"].values()), h["artifacts"])
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")

    # 2. /api/benchmark ------------------------------------------------------
    def test_02_benchmark_full_report(self):
        status, _, b = self.get_json("/api/benchmark")
        self.assertEqual(status, 200)
        self.assertEqual(b["modes"], self.report["modes"])
        self.assertEqual(b["delta_b_minus_a"], self.report["delta_b_minus_a"])
        self.assertEqual(b["dataset"]["sha256"], self.summary["dataset_sha256"])
        self.assertIs(b["dry_run"], True)
        a, m = b["modes"][MODE_SILOED], b["modes"][MODE_MEKO]
        self.assertEqual(m["campaigns_stopped_pre_takeover"], 18)
        self.assertEqual(m["usd_lost"], 0.0)
        self.assertGreater(m["campaigns_stopped_pre_takeover"], a["campaigns_stopped_pre_takeover"])
        self.assertLess(m["false_positives_total"], a["false_positives_total"])
        for mode in (a, m):
            self.assertEqual(mode["meko_telemetry"]["live_api_calls"], 0)
            self.assertIs(mode["audit_chain_valid"], True)

    def test_03_benchmark_mode_filter(self):
        for alias, mode in (("a", MODE_SILOED), ("B", MODE_MEKO), (MODE_MEKO, MODE_MEKO)):
            status, _, b = self.get_json("/api/benchmark?mode=" + alias)
            self.assertEqual(status, 200)
            self.assertEqual(b["mode"], mode)
            self.assertEqual(b["metrics"], self.report["modes"][mode])
            self.assertNotIn("modes", b)
        status, _, err = self.get_json("/api/benchmark?mode=zzz")
        self.assertEqual(status, 400)
        self.assertIn("unknown mode", err["error"])
        status, _, err = self.get_json("/api/benchmark?mode=a&mode=b")
        self.assertEqual(status, 400)

    # 3. /api/campaigns ------------------------------------------------------
    def test_04_campaigns_and_graph(self):
        status, _, c = self.get_json("/api/campaigns")
        self.assertEqual(status, 200)
        self.assertEqual(c["total"], 18)
        self.assertEqual(c["ring_counts"], {"RING_ALPHA_PROXY": 5, "RING_BETA_SIMSWAP": 5, "STANDALONE": 8})
        self.assertEqual([x["campaign_id"] for x in c["campaigns"]],
                         [x["campaign_id"] for x in self.summary["campaigns"]])
        repeat = 0
        for camp in c["campaigns"]:
            for mode in (MODE_SILOED, MODE_MEKO):
                o = camp["outcomes"][mode]
                self.assertIsNotNone(o)
                self.assertEqual(len(o["step_decisions"]), 5)
            self.assertTrue(camp["outcomes"][MODE_MEKO]["stopped_pre_takeover"], camp["campaign_id"])
            if camp["outcomes"][MODE_MEKO]["is_repeat_ring"]:
                repeat += 1
                self.assertEqual(camp["outcomes"][MODE_MEKO]["first_block_step"], 1)
                self.assertTrue(camp["matched_patterns"], "repeat ring %s has no pattern hit" % camp["campaign_id"])
        self.assertEqual(repeat, 8)

        g = c["graph"]
        ids = [n["id"] for n in g["nodes"]]
        self.assertEqual(len(ids), len(set(ids)))
        by_type = {}
        for n in g["nodes"]:
            by_type[n["type"]] = by_type.get(n["type"], 0) + 1
        self.assertEqual(by_type["ring"], 3)
        self.assertEqual(by_type["campaign"], 18)
        self.assertEqual(by_type.get("pattern", 0), len(c["promoted_patterns"]))
        self.assertGreater(by_type.get("pattern", 0), 0)
        id_set = set(ids)
        types = {n["id"]: n["type"] for n in g["nodes"]}
        for link in g["links"]:
            self.assertIn(link["source"], id_set)
            self.assertIn(link["target"], id_set)
            if link["kind"] == "pattern_match":
                self.assertEqual(types[link["source"]], "pattern")
                self.assertEqual(types[link["target"]], "campaign")
        self.assertTrue(any(lk["kind"] == "pattern_match" for lk in g["links"]))

    def test_05_campaigns_mode_filter(self):
        status, _, c = self.get_json("/api/campaigns?mode=a")
        self.assertEqual(status, 200)
        self.assertEqual(c["selected_mode"], MODE_SILOED)
        for camp in c["campaigns"]:
            self.assertEqual(camp["outcome"], camp["outcomes"][MODE_SILOED])
        lost = sum(1 for camp in c["campaigns"] if not camp["outcome"]["takeover_prevented"])
        self.assertEqual(lost, self.report["modes"][MODE_SILOED]["takeovers_completed_step5"])

    # 4. /api/audit/verify ---------------------------------------------------
    def test_06_audit_verify(self):
        status, _, v = self.get_json("/api/audit/verify")
        self.assertEqual(status, 200)
        self.assertIs(v["all_valid"], True)
        runs = {r["run_id"]: r for r in v["runs"]}
        for mode in (MODE_SILOED, MODE_MEKO):
            m = self.report["modes"][mode]
            r = runs[m["run_id"]]
            self.assertIs(r["valid"], True)
            self.assertEqual(r["receipt_count"], m["audit_receipt_count"])
            self.assertEqual(r["chain_head_sha256"], m["final_receipt_sha256"])
            self.assertEqual(r["finalized_receipt_sha256"], m["final_receipt_sha256"])
            self.assertIs(r["matches_report"], True)
        run_b = self.report["modes"][MODE_MEKO]["run_id"]
        status, _, one = self.get_json("/api/audit/verify?run_id=" + run_b)
        self.assertEqual((status, one["runs_checked"], one["runs"][0]["run_id"]), (200, 1, run_b))
        self.assertEqual(self.get_json("/api/audit/verify?run_id=no-such-run")[0], 404)
        self.assertEqual(self.get_json("/api/audit/verify?run_id=bad%20id%27")[0], 400)

    # 5. frontend ------------------------------------------------------------
    def test_07_frontend_served(self):
        status, headers, body = self.get("/")
        self.assertEqual(status, 200)
        self.assertTrue(headers["content-type"].startswith("text/html"))
        self.assertIn("frame-ancestors 'none'", headers.get("content-security-policy", ""))
        html = body.decode("utf-8")
        self.assertEqual(body, FRONTEND_INDEX.read_bytes())
        for needle in ('type="importmap"', "three.module.js", "OrbitControls", "WebGLRenderer",
                       "/api/health", "/api/benchmark", "/api/campaigns", "/api/audit/verify",
                       'data-mode="siloed_baseline"', 'data-mode="meko_shared_memory"'):
            self.assertIn(needle, html)
        self.assertNotIn("innerHTML", html)
        status, headers, body = self.get("/index.html", method="HEAD")
        self.assertEqual((status, body), (200, b""))
        self.assertEqual(int(headers["content-length"]), FRONTEND_INDEX.stat().st_size)

    # 6. security / routing --------------------------------------------------
    def test_08_routing_and_traversal(self):
        for path in ("/.env", "/../.env", "/%2e%2e/.env", "/..%2f.env", "/%2e%2e%2fbackend/app/server.py",
                     "/frontend/../.env", "/..\\.env", "/C:/Windows/win.ini", "/data/dataset_summary.json",
                     "/nope.html"):
            status, _, _ = self.get(path)
            self.assertEqual(status, 404, path)
        status, _, err = self.get_json("/api/nope")
        self.assertEqual((status, err["status"]), (404, 404))
        status, headers, _ = self.get_json("/api/health", method="POST")
        self.assertEqual(status, 405)
        self.assertEqual(headers.get("allow"), "GET, HEAD")

    def test_09_concurrent_requests(self):
        results = []
        lock = threading.Lock()

        def worker(path):
            status, _, _ = _request(self.port, path)
            with lock:
                results.append(status)

        threads = [threading.Thread(target=worker, args=(p,))
                   for p in ("/api/campaigns", "/api/audit/verify", "/api/benchmark", "/api/health") * 3]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(results, [200] * 12)

    # 7. zero network, no events file, no secret leak -------------------------
    def test_10_offline_and_no_secret_leak(self):
        for path in ("/api/health", "/api/benchmark", "/api/campaigns", "/api/audit/verify", "/"):
            self.get(path)
        import urllib.request
        urllib.request.urlopen.assert_not_called()
        self.assertEqual(EVENTS_OPEN_ATTEMPTS, [], "server opened events_2000.jsonl")
        key = MekoConfig.from_env().api_key.strip()
        blob = b"".join(self.bodies)
        self.assertNotIn(b"mko_tkn_", blob)
        self.assertNotIn(b"MEKO_API_KEY", blob)
        if key:
            self.assertNotIn(key.encode("utf-8"), blob)


# --------------------------------------------------------------------------- isolated temp artifacts
class TestPhase3Isolated(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.data = Path(self.tmp.name) / "data"
        self.data.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def _app(self):
        return TrailGuardApp(data_dir=self.data)

    def _seed_audit_db(self, receipts=4):
        store = AuditStore(self.data / "trailguard_audit.db")
        store.start_run("tamper-run", MODE_MEKO, "f" * 64, started_at="2027-01-05T08:00:00+00:00")
        for i in range(receipts):
            store.record_receipt("tamper-run", "EVT-%04d" % (i + 1), "ACC-1001", "ATO-001", "login",
                                 "login_success_after_retries", "BLOCK_AND_FREEZE", 0.9 - i * 0.01,
                                 ["login", "device"], ["PAT-X"])
        store.finalize_run("tamper-run", {"mode": MODE_MEKO})
        store.close()

    def test_11_audit_tamper_detected_over_http(self):
        shutil.copyfile(SUMMARY_FILE, self.data / SUMMARY_FILE.name)
        self._seed_audit_db()
        server, thread = _start(self._app())
        port = server.server_address[1]
        try:
            status, _, v = _json(port, "/api/audit/verify")
            self.assertEqual(status, 200)
            self.assertIs(v["all_valid"], True)
            self.assertEqual(v["runs"][0]["receipt_count"], 4)

            conn = sqlite3.connect(self.data / "trailguard_audit.db")
            with conn:
                conn.execute("UPDATE audit_receipts SET risk_score = 0.01 WHERE seq = 2")
            conn.close()
            status, _, v = _json(port, "/api/audit/verify?run_id=tamper-run")
            self.assertEqual(status, 200)
            self.assertIs(v["all_valid"], False)
            self.assertIs(v["runs"][0]["valid"], False)
            self.assertIn("seq 2", v["runs"][0]["message"])
        finally:
            _stop(server, thread)

    def test_12_audit_deleted_tail_detected(self):
        self._seed_audit_db()
        conn = sqlite3.connect(self.data / "trailguard_audit.db")
        with conn:
            conn.execute("DELETE FROM audit_receipts WHERE seq = (SELECT MAX(seq) FROM audit_receipts)")
        conn.close()
        v = self._app().audit_verify()
        self.assertIs(v["all_valid"], False)
        self.assertIn("count", v["runs"][0]["message"])

    def test_13_missing_artifacts_degrade_cleanly(self):
        server, thread = _start(self._app())
        port = server.server_address[1]
        try:
            status, _, h = _json(port, "/api/health")
            self.assertEqual(status, 200)
            self.assertEqual(h["status"], "degraded")
            self.assertFalse(h["artifacts"]["ab_benchmark_report"])
            self.assertIsNone(h["benchmark_live_api_calls"])
            for path in ("/api/benchmark", "/api/campaigns", "/api/audit/verify"):
                status, _, err = _json(port, path)
                self.assertEqual(status, 503, path)
                self.assertTrue(err["error"])
        finally:
            _stop(server, thread)
        self.assertFalse((self.data / "trailguard_audit.db").exists(), "verify must not create the audit db")

    def test_14_campaigns_without_report(self):
        shutil.copyfile(SUMMARY_FILE, self.data / SUMMARY_FILE.name)
        c = self._app().campaigns()
        self.assertEqual(c["total"], 18)
        self.assertIs(c["report_available"], False)
        self.assertTrue(all(camp["outcomes"][MODE_MEKO] is None for camp in c["campaigns"]))
        self.assertFalse(any(n["type"] == "pattern" for n in c["graph"]["nodes"]))

    def test_15_dry_run_false_reported_and_server_refuses(self):
        with mock.patch.dict(os.environ, {"DRY_RUN": "false"}):
            self.assertIs(self._app().health()["dry_run"], False)
            self.assertEqual(self._app().health()["status"], "degraded")
            with mock.patch("app.server.create_server") as cs, mock.patch("sys.stderr", new=io.StringIO()):
                self.assertEqual(server_main(["--port", "0"]), 2)
                cs.assert_not_called()

    def test_16_build_graph_dedupes_shared_entities(self):
        camps = [
            {"campaign_id": "ATO-001", "ring": "RING_ALPHA_PROXY", "account_id": "ACC-1001", "device_id": "fp_emu_7710",
             "beneficiary_id": "MULE_WIRE_9011", "takeover_amount_usd": 10000.0,
             "matched_patterns": [{"pattern_id": "PAT-1"}]},
            {"campaign_id": "ATO-002", "ring": "RING_ALPHA_PROXY", "account_id": "ACC-1002", "device_id": "fp_emu_7711",
             "beneficiary_id": "MULE_WIRE_9011", "takeover_amount_usd": 12000.0,
             "matched_patterns": [{"pattern_id": "PAT-1"}, {"pattern_id": "PAT-MISSING"}]},
        ]
        g = build_graph(camps, [{"pattern_id": "PAT-1", "device_prefix": "fp_emu_77", "asn": "AS36924"}])
        ids = [n["id"] for n in g["nodes"]]
        self.assertEqual(ids.count("beneficiary:MULE_WIRE_9011"), 1)
        self.assertEqual(ids.count("ring:RING_ALPHA_PROXY"), 1)
        matches = [lk for lk in g["links"] if lk["kind"] == "pattern_match"]
        self.assertEqual(len(matches), 2)  # dangling PAT-MISSING link dropped
        self.assertTrue(all(lk["source"] in ids and lk["target"] in ids for lk in g["links"]))

    def test_17_static_resolution_is_confined(self):
        app = TrailGuardApp()
        self.assertEqual(app.resolve_static("/"), FRONTEND_INDEX.resolve())
        self.assertEqual(app.resolve_static("/index.html"), FRONTEND_INDEX.resolve())
        for bad in ("/../.env", "/%2e%2e/.env", "/.env", "/..%5c.env", "/a/../../.env", "/C:%5cWindows%5cwin.ini",
                    "/index.html%00.js"):
            self.assertIsNone(app.resolve_static(bad), bad)

    def test_18_file_hygiene(self):
        for path in (SERVER_FILE, FRONTEND_INDEX, Path(__file__)):
            raw = path.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "%s has BOM" % path.name)
            self.assertNotIn(b"\r", raw, "%s has CR" % path.name)
            self.assertTrue(all(b < 128 for b in raw), "%s is not pure ASCII" % path.name)


if __name__ == "__main__":
    unittest.main()
