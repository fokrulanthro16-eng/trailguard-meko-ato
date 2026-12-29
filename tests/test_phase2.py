"""Phase 2 verification suite for TrailGuard (stdlib unittest only).

All network access is disabled for the whole module: ``urllib.request.urlopen``
is replaced by a mock that fails the test if it is ever called.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.agents.orchestrator import (  # noqa: E402
    BLOCK_AND_FREEZE,
    MODE_MEKO,
    MODE_SILOED,
    beneficiary_prefix_of,
    decision_tier,
    device_prefix_of,
)
from app.benchmark.ab_runner import run_ab_benchmark  # noqa: E402
from app.db.audit_store import GENESIS_HASH, AuditStore, verify_audit_chain  # noqa: E402
from app.meko.client import (  # noqa: E402
    LocalMekoStore,
    MekoClient,
    MekoConfig,
    QuotaGuardError,
    load_env_file,
)

ENV_FILE = REPO_ROOT / ".env"
FETCH_SCRIPT = REPO_ROOT / "tools" / "fetch_datapacks.ps1"
FAKE_KEY = "mko_tkn_TESTONLY_not_a_real_key_0000"


def _no_network(*args, **kwargs):
    raise AssertionError("network access attempted during Phase 2 tests")


class TestPhase2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.urlopen_patch = mock.patch("urllib.request.urlopen", side_effect=_no_network)
        cls.urlopen_mock = cls.urlopen_patch.start()
        cls.config = MekoConfig.from_env(ENV_FILE)
        cls.store1 = AuditStore(":memory:")
        cls.store2 = AuditStore(":memory:")
        cls.report1 = run_ab_benchmark(config=cls.config, audit_store=cls.store1, write_report=False)
        cls.report2 = run_ab_benchmark(config=cls.config, audit_store=cls.store2, write_report=False)
        cls.a = cls.report1["modes"][MODE_SILOED]
        cls.b = cls.report1["modes"][MODE_MEKO]

    @classmethod
    def tearDownClass(cls):
        cls.urlopen_patch.stop()
        cls.store1.close()
        cls.store2.close()

    # 1. DRY_RUN => zero live calls ----------------------------------------
    def test_01_dry_run_zero_live_calls(self):
        self.assertEqual(load_env_file(ENV_FILE).get("DRY_RUN", "").lower(), "true")
        self.assertTrue(self.config.dry_run)
        self.assertTrue(self.report1["dry_run"])
        for report in (self.report1, self.report2):
            for mode in (MODE_SILOED, MODE_MEKO):
                tele = report["modes"][mode]["meko_telemetry"]
                self.assertTrue(tele["dry_run"])
                self.assertEqual(tele["live_api_calls"], 0)
        # Mode B really used shared memory; Mode A did not touch it at all.
        self.assertEqual(self.b["meko_telemetry"]["raw_reads"], 2000)
        self.assertGreater(self.b["meko_telemetry"]["raw_writes"], 0)
        self.assertGreater(self.b["meko_telemetry"]["pattern_promotions"], 0)
        self.assertEqual(self.a["meko_telemetry"]["raw_reads"] + self.a["meko_telemetry"]["raw_writes"], 0)
        self.urlopen_mock.assert_not_called()

    def test_01b_benchmark_refuses_live_mode(self):
        live_cfg = MekoConfig(api_key=FAKE_KEY, dry_run=False, max_live_calls=0)
        with self.assertRaises(RuntimeError):
            run_ab_benchmark(config=live_cfg, audit_store=AuditStore(":memory:"), write_report=False)
        self.urlopen_mock.assert_not_called()

    # 2. Reproducibility ----------------------------------------------------
    def test_02_reproducible(self):
        self.assertEqual(self.report1, self.report2)
        b2 = self.report2["modes"][MODE_MEKO]
        self.assertEqual(self.b["final_receipt_sha256"], b2["final_receipt_sha256"])
        self.assertRegex(self.b["final_receipt_sha256"], r"^[0-9a-f]{64}$")
        self.assertNotEqual(self.b["final_receipt_sha256"], GENESIS_HASH)

    # 3. Mode B strictly outperforms Mode A --------------------------------
    def test_03a_campaigns_stopped_pre_takeover(self):
        self.assertEqual(self.a["total_campaigns"], 18)
        self.assertEqual(self.b["total_campaigns"], 18)
        self.assertGreater(self.b["campaigns_stopped_pre_takeover"], self.a["campaigns_stopped_pre_takeover"])
        self.assertEqual(self.b["campaigns_stopped_pre_takeover"], 18)
        self.assertEqual(self.b["takeovers_completed_step5"], 0)
        self.assertEqual(self.b["usd_lost"], 0.0)
        self.assertEqual(self.b["usd_prevented"], self.b["usd_at_risk_total"])
        self.assertGreater(self.a["usd_lost"], 0.0)
        for outcome in self.b["campaign_outcomes"]:
            self.assertIsNotNone(outcome["first_block_step"])
            self.assertLessEqual(outcome["first_block_step"], 4)
            self.assertEqual(outcome["step_decisions"][4], BLOCK_AND_FREEZE)

    def test_03b_collective_learning_repeat_rings(self):
        self.assertEqual(self.b["repeat_ring_campaigns"], 8)
        self.assertGreaterEqual(self.b["step1_ring_interceptions"], 8)
        self.assertEqual(self.b["mean_detection_step_repeat_rings"], 1.0)
        self.assertEqual(self.a["step1_ring_interceptions"], 0)
        prefixes = {p["device_prefix"] for p in self.b["promoted_patterns"]}
        self.assertIn("fp_emu_77", prefixes)
        self.assertIn("fp_simswap_44", prefixes)
        self.assertEqual(self.a["promoted_patterns"], [])

    def test_03c_false_positive_discipline(self):
        self.assertEqual(self.b["false_positives_hard_negatives"], 0)
        self.assertLess(self.b["false_positives_total"], self.a["false_positives_total"])
        self.assertGreater(self.a["false_positives_hard_negatives"], 0)
        self.assertLessEqual(self.b["benign_block_rate_pct"], self.a["benign_block_rate_pct"])

    # 4. Audit chain integrity ---------------------------------------------
    def test_04a_audit_chain_valid_on_clean_run(self):
        for mode in (MODE_SILOED, MODE_MEKO):
            metrics = self.report1["modes"][mode]
            self.assertTrue(metrics["audit_chain_valid"])
            ok, count, msg = verify_audit_chain(self.store1, metrics["run_id"])
            self.assertTrue(ok, msg)
            self.assertEqual(count, metrics["audit_receipt_count"])
            self.assertGreater(count, 0)

    def test_04b_tampered_receipt_detected(self):
        run_id = self.report2["modes"][MODE_MEKO]["run_id"]
        ok, _, msg = self.store2.verify_audit_chain(run_id)
        self.assertTrue(ok, msg)
        seq = self.store2.conn.execute(
            "SELECT seq FROM audit_receipts WHERE run_id = ? ORDER BY seq LIMIT 1 OFFSET 5", (run_id,)).fetchone()[0]
        with self.store2.conn:
            self.store2.conn.execute("UPDATE audit_receipts SET risk_score = 0.01 WHERE seq = ?", (seq,))
        ok, count, msg = self.store2.verify_audit_chain(run_id)
        self.assertFalse(ok)
        self.assertEqual(count, 5)
        self.assertIn("mismatch", msg)

    def test_04c_deleted_rows_detected(self):
        store = AuditStore(":memory:")
        store.start_run("r1", MODE_MEKO, "0" * 64)
        for i in range(6):
            store.record_receipt("r1", "EVT-%04d" % i, "ACC-1001", None, "login", "x",
                                 BLOCK_AND_FREEZE, 0.8, ["login"], [])
        store.finalize_run("r1", {})
        self.assertTrue(store.verify_audit_chain("r1")[0])
        with store.conn:
            store.conn.execute("DELETE FROM audit_receipts WHERE seq = (SELECT MAX(seq) FROM audit_receipts)")
        self.assertFalse(store.verify_audit_chain("r1")[0])  # tail deletion vs finalized head
        with store.conn:
            store.conn.execute("DELETE FROM audit_receipts WHERE seq = 2")
        ok, _, msg = store.verify_audit_chain("r1")
        self.assertFalse(ok)
        self.assertIn("prev_hash", msg)
        store.close()

    # 5. Quota circuit breaker ----------------------------------------------
    def test_05_quota_guard_blocks_before_http(self):
        client = MekoClient(MekoConfig(api_key=FAKE_KEY), dry_run=False, max_live_calls=0)
        self.assertFalse(client.dry_run)
        calls = [
            lambda: client.list_datapacks(),
            lambda: client.query_raw_signals("ACC-1001", 120, "2027-01-05T10:00:00+00:00"),
            lambda: client.write_raw_signal({"account_id": "ACC-1001", "timestamp": "2027-01-05T10:00:00+00:00"}),
            lambda: client.query_confirmed_patterns(asn="AS36924"),
            lambda: client.promote_confirmed_pattern({"asn": "AS36924", "device_prefix": "fp_emu_77"}),
        ]
        with mock.patch("urllib.request.urlopen") as urlopen:
            for call in calls:
                with self.assertRaises(QuotaGuardError):
                    call()
            urlopen.assert_not_called()
        self.assertEqual(client.live_api_calls, 0)
        self.assertNotIn(FAKE_KEY, repr(client))
        self.assertNotIn(FAKE_KEY, repr(client.config))

    # Extra unit coverage ---------------------------------------------------
    def test_06_local_store_semantics(self):
        store = LocalMekoStore()
        store.write_raw_signal({"account_id": "ACC-1", "timestamp": "2027-01-05T08:00:00+00:00",
                                "channel": "login", "asn": "AS1", "device_id": "fp_emu_7710"})
        store.write_raw_signal({"account_id": "ACC-1", "timestamp": "2027-01-05T11:00:00+00:00",
                                "channel": "device", "asn": "AS1"})
        self.assertEqual(len(store.query_raw_signals("ACC-1")), 2)
        self.assertEqual(len(store.query_raw_signals("ACC-1", 120, "2027-01-05T11:30:00+00:00")), 1)
        self.assertEqual(len(store.query_raw_by("device_id", "fp_emu_7710")), 1)
        first = store.promote_confirmed_pattern({"asn": "AS1", "device_prefix": "fp_emu_77", "promoted_at": "t1"})
        again = store.promote_confirmed_pattern({"asn": "AS1", "device_prefix": "fp_emu_77", "promoted_at": "t2"})
        self.assertFalse(first["deduplicated"])
        self.assertTrue(again["deduplicated"])
        self.assertEqual(len(store.confirmed_patterns), 1)
        hits = store.query_confirmed_patterns(device_id="fp_emu_7714")
        self.assertEqual(hits[0]["match_on"], ["device_prefix"])
        self.assertEqual(store.query_confirmed_patterns(device_id="dev_trusted_1234", asn="AS2"), [])
        self.assertEqual(device_prefix_of("fp_simswap_4413"), "fp_simswap_44")
        self.assertEqual(beneficiary_prefix_of("CRYPTO_OFFRAMP_882"), "CRYPTO_OFFRAMP_88")
        self.assertEqual(decision_tier(0.44), "ALLOW")
        self.assertEqual(decision_tier(0.45), "STEP_UP_MFA")
        self.assertEqual(decision_tier(0.75), "BLOCK_AND_FREEZE")

    def test_07_fetch_script_uses_meko_schema(self):
        text = FETCH_SCRIPT.read_text(encoding="ascii")
        self.assertNotIn("?limit=100", text)
        self.assertIn("/datapacks\"", text)
        self.assertIn("'datapack_name'", text)
        self.assertIn("'datapack_id'", text)


if __name__ == "__main__":
    unittest.main()
