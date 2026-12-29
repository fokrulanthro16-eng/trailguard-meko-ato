"""Phase 5 verification suite: traces, tamper demo, static snapshots, secret audit, hygiene."""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import re
import shutil
import subprocess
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

from app.meko.client import MekoConfig  # noqa: E402
from app.server import TrailGuardApp, create_server  # noqa: E402

DATA_DIR = REPO_ROOT / "data"
FRONTEND_DIR = REPO_ROOT / "frontend"
STATIC_DATA_DIR = FRONTEND_DIR / "static_data"
DOCS_DIR = REPO_ROOT / "docs"
SCRIPTS_DIR = REPO_ROOT / "scripts"
TOOLS_DIR = REPO_ROOT / "tools"
AUDIT_DB = DATA_DIR / "trailguard_audit.db"
ENV_FILE = REPO_ROOT / ".env"

EXPECTED_STATIC_FILES = (
    "health.json",
    "benchmark.json",
    "campaigns.json",
    "audit_verify.json",
    "audit_tamper_demo.json",
    "traces.json",
    "smoke_proof.json",
)
UTF8_BOM = b"\xef\xbb\xbf"
TOKEN_RE = re.compile(r"mko_tkn_[A-Za-z0-9_\-]+")
BEARER_RE = re.compile(r"(?i)authorization\s*[:=]\s*bearer\s+[A-Za-z0-9._~+/=\-]+")
SCRIPT_RE = re.compile(r"<script(?:\s+type=\"module\")?>(.*?)</script>", re.DOTALL)


def _no_network(*args, **kwargs):
    raise AssertionError("network access attempted during Phase 5 tests")


def setUpModule():
    TestPhase5Server._net_patch = mock.patch("urllib.request.urlopen", side_effect=_no_network)
    TestPhase5Server._net_patch.start()


def tearDownModule():
    TestPhase5Server._net_patch.stop()


def _request(port: int, path: str, method: str = "GET"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
    finally:
        conn.close()


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestPhase5Server(unittest.TestCase):
    _net_patch = None

    @classmethod
    def setUpClass(cls):
        cls.server = create_server("127.0.0.1", 0, TrailGuardApp(), quiet=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def get_json(self, path: str):
        status, headers, body = _request(self.port, path)
        self.assertTrue(headers.get("content-type", "").startswith("application/json"), path)
        return status, json.loads(body.decode("utf-8"))

    def test_01_traces_endpoint_and_graph_links(self):
        status, traces = self.get_json("/api/traces")
        self.assertEqual(status, 200)
        self.assertEqual(traces["artifact"], "trailguard_decision_traces")
        self.assertEqual(len(traces["cases"]), 3)
        by_id = {c["case_id"]: c for c in traces["cases"]}
        self.assertEqual(set(by_id), {"case_1", "case_2", "case_3"})

        c1, c2, c3 = by_id["case_1"], by_id["case_2"], by_id["case_3"]
        self.assertEqual(c1["campaign_id"], "ATO-009")
        self.assertEqual(c1["mode_b_outcome"]["first_block_step"], 3)
        self.assertFalse(c1["mode_a_outcome"]["takeover_prevented"])
        self.assertTrue(c1["mode_b_outcome"]["takeover_prevented"])
        self.assertTrue(c1["promoted_pattern_ids"])

        self.assertEqual(c2["campaign_id"], "ATO-011")
        self.assertEqual(c2["ring_id"], "RING_BETA_SIMSWAP")
        self.assertEqual(c2["mode_b_outcome"]["first_block_step"], 1)
        self.assertTrue(c2["matched_pattern_ids"])

        self.assertEqual(c3["cohort_metrics"]["mode_a_false_positives"], 40)
        self.assertEqual(c3["cohort_metrics"]["mode_b_false_positives"], 0)
        self.assertEqual(c3["mode_b_outcome"]["decision"], "ALLOW")

        _, camps = self.get_json("/api/campaigns")
        graph_ids = {n["id"] for n in camps["graph"]["nodes"]}
        for case in traces["cases"]:
            self.assertTrue(case["graph_node_ids"], case["case_id"])
            for nid in case["graph_node_ids"]:
                self.assertIn(nid, graph_ids, "%s missing graph node %s" % (case["case_id"], nid))
            for step in case["timeline"]:
                self.assertIn("mode_a", step)
                self.assertIn("mode_b", step)
                self.assertIn("meko_ops", step)
                if step["mode_b"]["decision"] != "ALLOW":
                    self.assertEqual(len(step["mode_b"]["receipt_sha256"]), 64)
                    self.assertEqual(len(step["mode_b"]["prev_hash"]), 64)

    def test_02_smoke_proof_endpoint(self):
        status, proof = self.get_json("/api/smoke-proof")
        self.assertEqual(status, 200)
        self.assertEqual(proof["artifact"], "trailguard_live_meko_smoke_proof")
        self.assertIs(proof["contains_credentials"], False)
        self.assertIn("ato-raw-signals", proof["datapacks"])
        self.assertIn("ato-confirmed-patterns", proof["datapacks"])
        self.assertIn("live_api_calls_used", proof)
        self.assertIn("proof_sha256", proof)
        self.assertTrue(proof["steps"])
        for step in proof["steps"]:
            self.assertIn("status", step)
            self.assertIn("latency_ms", step)

        # Missing proof degrades to structured status object
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            app = TrailGuardApp(data_dir=Path(tmp))
            missing = app.smoke_proof()
            self.assertIs(missing["available"], False)
            self.assertEqual(missing["overall_status"], "not_run")

    def test_03_tamper_demo_non_destructive_and_byte_identical_db(self):
        before_db_sha = _sha256_file(AUDIT_DB)
        status, demo = self.get_json("/api/audit/tamper-demo")
        after_db_sha = _sha256_file(AUDIT_DB)

        self.assertEqual(before_db_sha, after_db_sha, "trailguard_audit.db was modified by /api/audit/tamper-demo")
        self.assertEqual(status, 200)
        self.assertIs(demo["in_memory_only"], True)
        self.assertIs(demo["disk_db_untouched"], True)
        self.assertIs(demo["before_valid"], True)
        self.assertIs(demo["after_valid"], False)
        self.assertIsInstance(demo["tampered_receipt_index"], int)
        self.assertGreater(demo["tampered_receipt_index"], 0)
        self.assertEqual(len(demo["expected_hash"]), 64)
        self.assertEqual(len(demo["actual_hash"]), 64)
        self.assertNotEqual(demo["expected_hash"], demo["actual_hash"])
        self.assertIn("mismatch", demo["detection_message"])

        # Real audit chain still verifies 100% valid afterwards
        status_v, verify = self.get_json("/api/audit/verify")
        self.assertEqual(status_v, 200)
        self.assertIs(verify["all_valid"], True)

    def test_04_static_snapshots_and_vercel_config(self):
        html = (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")
        for fname in EXPECTED_STATIC_FILES:
            path = STATIC_DATA_DIR / fname
            self.assertTrue(path.is_file(), "missing static snapshot: %s" % fname)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict)
            self.assertIn("./static_data/" + fname, html)

        # Cross-check static tamper demo & traces
        tamper = json.loads((STATIC_DATA_DIR / "audit_tamper_demo.json").read_text(encoding="utf-8"))
        self.assertIs(tamper["before_valid"], True)
        self.assertIs(tamper["after_valid"], False)

        vercel_cfg = json.loads((REPO_ROOT / "vercel.json").read_text(encoding="utf-8"))
        self.assertEqual(vercel_cfg.get("outputDirectory"), "frontend")

    def test_05_strict_secret_leak_audit(self):
        key = MekoConfig.from_env(ENV_FILE).api_key.strip() if ENV_FILE.exists() else ""
        candidates = [
            REPO_ROOT / "TRACE_WALKTHROUGH.md",
            REPO_ROOT / "README.md",
            REPO_ROOT / "vercel.json",
            DATA_DIR / "live_meko_smoke_proof.json",
            DATA_DIR / "decision_traces.json",
            FRONTEND_DIR / "index.html",
            DOCS_DIR / "pitch_deck.html",
            DOCS_DIR / "DEMO_SCRIPT.md",
            SCRIPTS_DIR / "record_demo.py",
            TOOLS_DIR / "build_submission_bundle.py",
        ] + [STATIC_DATA_DIR / f for f in EXPECTED_STATIC_FILES]

        for path in candidates:
            self.assertTrue(path.is_file(), "expected artifact missing: %s" % path)
            text = path.read_text(encoding="utf-8")
            if key and key != "REPLACE_WITH_YOUR_MEKO_KEY":
                self.assertNotIn(key, text, "MEKO_API_KEY leaked in %s" % path)
            self.assertIsNone(TOKEN_RE.search(text), "mko_tkn_ token leaked in %s" % path)
            self.assertIsNone(BEARER_RE.search(text), "Bearer header leaked in %s" % path)

    def test_06_frontend_and_deck_js_syntax_and_hygiene(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "node CLI must be available for JS syntax verification")

        checks = [
            (FRONTEND_DIR / "index.html", ".mjs"),
            (DOCS_DIR / "pitch_deck.html", ".js"),
        ]
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            for html_path, ext in checks:
                html = html_path.read_text(encoding="utf-8")
                self.assertNotIn("innerHTML", html, html_path.name)
                matches = SCRIPT_RE.findall(html)
                self.assertTrue(matches, "no inline script found in %s" % html_path.name)
                for idx, script in enumerate(matches):
                    js_file = Path(tmp) / ("%s_%d%s" % (html_path.stem, idx, ext))
                    js_file.write_bytes(script.encode("utf-8"))
                    proc = subprocess.run([node, "--check", str(js_file)], capture_output=True, text=True)
                    self.assertEqual(proc.returncode, 0, "%s JS check failed: %s" % (html_path.name, proc.stderr))

        hygiene_files = [
            REPO_ROOT / "TRACE_WALKTHROUGH.md",
            REPO_ROOT / "README.md",
            REPO_ROOT / "vercel.json",
            FRONTEND_DIR / "index.html",
            DOCS_DIR / "pitch_deck.html",
            DOCS_DIR / "DEMO_SCRIPT.md",
            SCRIPTS_DIR / "record_demo.py",
            TOOLS_DIR / "build_submission_bundle.py",
            Path(__file__),
        ] + [STATIC_DATA_DIR / f for f in EXPECTED_STATIC_FILES]

        for path in hygiene_files:
            raw = path.read_bytes()
            self.assertFalse(raw.startswith(UTF8_BOM), "%s has UTF-8 BOM" % path.name)
            self.assertNotIn(b"\r", raw, "%s has CRLF" % path.name)
            self.assertTrue(all(b < 128 for b in raw), "%s contains non-ASCII bytes" % path.name)

    def test_07_record_demo_dry_check(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "record_demo.py"), "--dry-check"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("TrailGuard demo recorder --dry-check", proc.stdout)
        self.assertIn("ffmpeg", proc.stdout)


if __name__ == "__main__":
    unittest.main()
