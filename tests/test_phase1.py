"""Phase 1 verification suite for TrailGuard (stdlib unittest only)."""

from __future__ import annotations

import hashlib
import json
import re
import sys
import tempfile
import unittest
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.benchmark.generator import generate_dataset  # noqa: E402

DATA_FILE = REPO_ROOT / "data" / "events_2000.jsonl"
SUMMARY_FILE = REPO_ROOT / "data" / "dataset_summary.json"
ENV_FILE = REPO_ROOT / ".env"
GITIGNORE_FILE = REPO_ROOT / ".gitignore"

UTF8_BOM = b"\xef\xbb\xbf"
BASE_TS = datetime(2027, 1, 5, 8, 0, 0, tzinfo=timezone.utc)
WINDOW_END = BASE_TS + timedelta(hours=72)

REQUIRED_KEYS = {
    "event_id",
    "timestamp",
    "channel",
    "account_id",
    "campaign_id",
    "ring_id",
    "campaign_step",
    "is_attack",
    "is_takeover_step",
    "is_hard_negative",
    "payload",
}
CHANNELS = {"login", "device", "support", "transaction"}
RINGS = {"RING_ALPHA_PROXY", "RING_BETA_SIMSWAP", None}
STEP_CHANNELS = {1: "login", 2: "device", 3: "support", 4: "transaction", 5: "transaction"}
STEP_ACTIONS = {
    1: "login_success_after_retries",
    2: "device_posture_change",
    3: "mfa_reset_and_phone_update",
    4: "micro_test_transfer",
    5: "high_value_wire_out",
}

EVENT_ID_RE = re.compile(r"^EVT-(\d{4})$")
ACCOUNT_RE = re.compile(r"^ACC-(\d{4})$")
CAMPAIGN_RE = re.compile(r"^ATO-(\d{3})$")


def _load_events():
    raw = DATA_FILE.read_bytes()
    lines = raw.decode("utf-8").split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    return raw, [json.loads(line) for line in lines]


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


class TestPhase1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not DATA_FILE.exists():
            raise AssertionError("%s missing: run backend/app/benchmark/generator.py first" % DATA_FILE)
        cls.raw, cls.events = _load_events()

    # 1. Determinism -------------------------------------------------------
    def test_01_deterministic_sha256(self):
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            s1 = generate_dataset(Path(d1))
            s2 = generate_dataset(Path(d2))
            self.assertEqual(s1["dataset_sha256"], s2["dataset_sha256"])
            b1 = (Path(d1) / "events_2000.jsonl").read_bytes()
            b2 = (Path(d2) / "events_2000.jsonl").read_bytes()
            self.assertEqual(b1, b2)
            self.assertEqual(hashlib.sha256(b1).hexdigest(), s1["dataset_sha256"])
            # Canonical repo dataset matches a fresh regeneration.
            self.assertEqual(hashlib.sha256(self.raw).hexdigest(), s1["dataset_sha256"])
            summary = json.loads(SUMMARY_FILE.read_text(encoding="utf-8"))
            self.assertEqual(summary["dataset_sha256"], s1["dataset_sha256"])

    # 2. File structure, IDs, ordering --------------------------------------
    def test_02_jsonl_ids_and_ordering(self):
        self.assertEqual(len(self.events), 2000)
        for i, ev in enumerate(self.events, start=1):
            self.assertIsInstance(ev, dict)
            self.assertEqual(ev["event_id"], "EVT-%04d" % i)
        stamps = [_parse_ts(ev["timestamp"]) for ev in self.events]
        for prev, cur in zip(stamps, stamps[1:]):
            self.assertLessEqual(prev, cur)
        self.assertGreaterEqual(stamps[0], BASE_TS)
        self.assertLess(stamps[-1], WINDOW_END)
        # Canonical serialization (sort_keys=True), LF separated.
        expected = "\n".join(json.dumps(ev, sort_keys=True) for ev in self.events) + "\n"
        self.assertEqual(self.raw, expected.encode("utf-8"))

    # 3. Exact counts --------------------------------------------------------
    def test_03_exact_counts(self):
        evs = self.events
        attacks = [e for e in evs if e["is_attack"]]
        self.assertEqual(len(attacks), 90)
        self.assertEqual(sum(1 for e in evs if e["is_takeover_step"]), 18)
        self.assertEqual(sum(1 for e in evs if e["is_hard_negative"]), 60)
        self.assertEqual(
            sum(1 for e in evs if not e["is_attack"] and not e["is_hard_negative"]), 1850
        )

        campaigns = {}
        for e in attacks:
            campaigns.setdefault(e["campaign_id"], []).append(e)
        self.assertEqual(sorted(campaigns), ["ATO-%03d" % i for i in range(1, 19)])
        ring_counts = Counter()
        for cid, steps in campaigns.items():
            self.assertEqual(len(steps), 5, cid)
            self.assertEqual(len({s["ring_id"] for s in steps}), 1, cid)
            ring_counts[steps[0]["ring_id"]] += 1
        self.assertEqual(ring_counts["RING_ALPHA_PROXY"], 5)
        self.assertEqual(ring_counts["RING_BETA_SIMSWAP"], 5)
        self.assertEqual(ring_counts[None], 8)

        summary = json.loads(SUMMARY_FILE.read_text(encoding="utf-8"))
        self.assertEqual(summary["seed"], 42)
        self.assertEqual(summary["total_events"], 2000)
        self.assertEqual(summary["total_accounts"], 120)
        self.assertEqual(summary["attack_events"], 90)
        self.assertEqual(summary["attack_campaigns"], 18)
        self.assertEqual(summary["hard_negative_events"], 60)
        self.assertEqual(summary["benign_background_events"], 1850)
        self.assertEqual(len(summary["campaigns"]), 18)

    def test_03b_campaign_step_order_and_payloads(self):
        campaigns = {}
        for e in self.events:
            if e["is_attack"]:
                campaigns.setdefault(e["campaign_id"], []).append(e)
        for cid, steps in campaigns.items():
            # Events are in chronological order, so steps must appear 1..5.
            self.assertEqual([s["campaign_step"] for s in steps], [1, 2, 3, 4, 5], cid)
            for s in steps:
                n = s["campaign_step"]
                self.assertEqual(s["channel"], STEP_CHANNELS[n], cid)
                self.assertEqual(s["payload"]["action"], STEP_ACTIONS[n], cid)
                self.assertEqual(s["is_takeover_step"], n == 5, cid)
            delta = _parse_ts(steps[4]["timestamp"]) - _parse_ts(steps[0]["timestamp"])
            self.assertTrue(timedelta(minutes=45) <= delta < timedelta(minutes=59), cid)
            self.assertIn(steps[3]["payload"]["amount_usd"], (0.99, 1.00, 1.50))
            self.assertTrue(9500 <= steps[4]["payload"]["amount_usd"] <= 24000)
            ring = steps[0]["ring_id"]
            if ring == "RING_ALPHA_PROXY":
                self.assertEqual(steps[0]["payload"]["asn"], "AS36924")
                self.assertTrue(steps[0]["payload"]["ip"].startswith("197.210.84."))
                self.assertRegex(steps[0]["payload"]["device_id"], r"^fp_emu_771[0-4]$")
                self.assertRegex(steps[4]["payload"]["beneficiary_id"], r"^MULE_WIRE_901[1-3]$")
            elif ring == "RING_BETA_SIMSWAP":
                self.assertEqual(steps[0]["payload"]["asn"], "AS9009")
                self.assertTrue(steps[0]["payload"]["ip"].startswith("89.187.175."))
                self.assertRegex(steps[0]["payload"]["device_id"], r"^fp_simswap_441[0-4]$")
                self.assertRegex(steps[4]["payload"]["beneficiary_id"], r"^CRYPTO_OFFRAMP_88[1-3]$")
                self.assertIs(steps[1]["payload"]["sim_swap_flag"], True)

    # 4. Schema ------------------------------------------------------------
    def test_04_schema_keys_and_types(self):
        for ev in self.events:
            eid = ev.get("event_id")
            self.assertEqual(set(ev.keys()), REQUIRED_KEYS, eid)
            self.assertRegex(ev["event_id"], EVENT_ID_RE)
            ts = _parse_ts(ev["timestamp"])
            self.assertIsNotNone(ts.tzinfo, eid)
            self.assertEqual(ts.utcoffset(), timedelta(0), eid)
            self.assertIn(ev["channel"], CHANNELS, eid)
            m = ACCOUNT_RE.match(ev["account_id"])
            self.assertIsNotNone(m, eid)
            self.assertTrue(1001 <= int(m.group(1)) <= 1120, eid)
            self.assertIn(ev["ring_id"], RINGS, eid)
            self.assertIs(type(ev["campaign_step"]), int, eid)
            for flag in ("is_attack", "is_takeover_step", "is_hard_negative"):
                self.assertIs(type(ev[flag]), bool, eid)
            self.assertIsInstance(ev["payload"], dict, eid)
            self.assertIsInstance(ev["payload"].get("action"), str, eid)

            if ev["is_attack"]:
                m = CAMPAIGN_RE.match(ev["campaign_id"] or "")
                self.assertIsNotNone(m, eid)
                self.assertTrue(1 <= int(m.group(1)) <= 18, eid)
                self.assertTrue(1 <= ev["campaign_step"] <= 5, eid)
                self.assertFalse(ev["is_hard_negative"], eid)
            else:
                self.assertIsNone(ev["campaign_id"], eid)
                self.assertIsNone(ev["ring_id"], eid)
                self.assertEqual(ev["campaign_step"], 0, eid)
                self.assertFalse(ev["is_takeover_step"], eid)
            self.assertEqual(ev["is_takeover_step"], ev["campaign_step"] == 5, eid)

    def test_04b_hard_negative_payloads(self):
        kinds = Counter()
        for ev in self.events:
            if not ev["is_hard_negative"]:
                continue
            p = ev["payload"]
            kinds[p["action"]] += 1
            self.assertTrue(p["device_id"].startswith("dev_trusted_"))
            if p["action"] == "legit_travel_login":
                self.assertIs(p["travel_notice_on_file"], True)
            elif p["action"] == "legit_known_device_wire":
                self.assertTrue(2200 <= p["amount_usd"] <= 5800)
                self.assertIs(p["is_new_beneficiary"], False)
            elif p["action"] == "legit_support":
                self.assertEqual(p["ticket_reason"], "statement_inquiry")
                self.assertIs(p["recovery_channel_changed"], False)
            else:
                self.fail("unexpected hard-negative action %r" % p["action"])
        self.assertEqual(sum(kinds.values()), 60)
        self.assertEqual(len(kinds), 3)

    # 5. Encoding hygiene ------------------------------------------------------
    def test_05_no_utf8_bom_and_lf_only(self):
        for path in (ENV_FILE, GITIGNORE_FILE, DATA_FILE):
            data = path.read_bytes()
            self.assertFalse(data.startswith(UTF8_BOM), "BOM found in %s" % path.name)
            self.assertNotIn(b"\r\n", data, "CRLF found in %s" % path.name)

    # 6. Safety ---------------------------------------------------------------
    def test_06_env_dry_run_true(self):
        lines = [ln.strip() for ln in ENV_FILE.read_text(encoding="utf-8").split("\n")]
        self.assertIn("DRY_RUN=true", lines)


if __name__ == "__main__":
    unittest.main(verbosity=2)
