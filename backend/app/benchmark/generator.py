"""Deterministic synthetic Account-Takeover (ATO) dataset generator for TrailGuard.

Standard library only. Produces exactly 2,000 events:
  * 90 attack events (18 multi-step campaigns x 5 steps)
  * 60 hard-negative benign events
  * 1,850 background benign events

Outputs (default ``<repo_root>/data``):
  * events_2000.jsonl     - canonical JSON lines (sort_keys=True), LF separated
  * dataset_summary.json  - counts, sha256 of the JSONL file, campaign manifest
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SEED = 42
TOTAL_EVENTS = 2000
NUM_ACCOUNTS = 120
NUM_CAMPAIGNS = 18
STEPS_PER_CAMPAIGN = 5
NUM_HARD_NEGATIVES = 60
WINDOW_HOURS = 72
BASE_TIMESTAMP = datetime(2027, 1, 5, 8, 0, 0, tzinfo=timezone.utc)

RING_ALPHA = "RING_ALPHA_PROXY"
RING_BETA = "RING_BETA_SIMSWAP"
NUM_ALPHA = 5
NUM_BETA = 5
NUM_STANDALONE = 8

CHANNELS = ("login", "device", "support", "transaction")
BACKGROUND_WEIGHTS = (38, 12, 5, 45)

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_OUT_DIR = REPO_ROOT / "data"

EVENTS_FILENAME = "events_2000.jsonl"
SUMMARY_FILENAME = "dataset_summary.json"

# (city, country, asn, ip_prefix)
HOME_LOCATIONS = (
    ("New York", "US", "AS7922", "73.42"),
    ("Chicago", "US", "AS7018", "99.18"),
    ("Austin", "US", "AS22773", "70.112"),
    ("Seattle", "US", "AS20115", "24.16"),
    ("Toronto", "CA", "AS812", "99.231"),
    ("London", "GB", "AS2856", "81.129"),
    ("Manchester", "GB", "AS5089", "86.14"),
    ("Berlin", "DE", "AS3320", "91.64"),
    ("Paris", "FR", "AS3215", "90.84"),
    ("Madrid", "ES", "AS3352", "83.44"),
    ("Amsterdam", "NL", "AS1136", "77.248"),
    ("Sydney", "AU", "AS1221", "110.142"),
)

TRAVEL_LOCATIONS = (
    ("Tokyo", "JP", "AS2516", "126.72"),
    ("Lisbon", "PT", "AS3243", "85.243"),
    ("Mexico City", "MX", "AS8151", "189.203"),
    ("Dubai", "AE", "AS5384", "94.200"),
    ("Singapore", "SG", "AS9506", "116.86"),
    ("Rome", "IT", "AS3269", "79.12"),
)

ALPHA_ORIGIN = ("Lagos", "NG", "AS36924", "197.210.84")
BETA_ORIGIN = ("Bucharest", "RO", "AS9009", "89.187.175")

STANDALONE_ORIGINS = (
    ("Sao Paulo", "BR", "AS28573", "177.38"),
    ("Hanoi", "VN", "AS45899", "113.161"),
    ("Jakarta", "ID", "AS17974", "36.80"),
    ("Kyiv", "UA", "AS15895", "93.72"),
    ("Manila", "PH", "AS9299", "112.198"),
    ("Karachi", "PK", "AS17557", "39.32"),
    ("Caracas", "VE", "AS8048", "186.24"),
    ("Dhaka", "BD", "AS24389", "103.92"),
)

ATTACK_TICKET_REASONS = (
    "lost_phone_need_mfa_reset",
    "locked_out_urgent_travel",
    "new_number_cannot_receive_otp",
    "authenticator_app_wiped",
)

BENIGN_TICKET_REASONS = (
    "card_replacement",
    "fee_dispute",
    "address_update",
    "statement_inquiry",
    "limit_increase_question",
)

BENIGN_TX_ACTIONS = ("card_purchase", "bill_pay", "p2p_transfer", "subscription_charge")
BENIGN_DEVICE_ACTIONS = ("device_heartbeat", "app_version_update", "biometric_check")
HARD_NEGATIVE_KINDS = ("legit_travel_login", "legit_known_device_wire", "legit_support")


def _iso(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def _ip(rng: random.Random, prefix: str) -> str:
    parts = prefix.split(".")
    while len(parts) < 3:
        parts.append(str(rng.randint(0, 255)))
    return ".".join(parts + [str(rng.randint(2, 254))])


def _build_accounts(rng: random.Random) -> List[Dict[str, Any]]:
    accounts: List[Dict[str, Any]] = []
    device_numbers = rng.sample(range(1000, 10000), NUM_ACCOUNTS)
    for i in range(NUM_ACCOUNTS):
        city, country, asn, ip_prefix = rng.choice(HOME_LOCATIONS)
        accounts.append(
            {
                "account_id": "ACC-%04d" % (1001 + i),
                "home_city": city,
                "home_country": country,
                "home_asn": asn,
                "home_ip_prefix": ip_prefix,
                "known_device": "dev_trusted_%04d" % device_numbers[i],
                "avg_tx_usd": round(rng.uniform(45.0, 420.0), 2),
                "balance_usd": round(rng.uniform(8500.0, 65000.0), 2),
            }
        )
    return accounts


def _event(
    ts: datetime,
    channel: str,
    account_id: str,
    payload: Dict[str, Any],
    *,
    campaign_id: Optional[str] = None,
    ring_id: Optional[str] = None,
    campaign_step: int = 0,
    is_attack: bool = False,
    is_takeover_step: bool = False,
    is_hard_negative: bool = False,
) -> Dict[str, Any]:
    return {
        "event_id": None,  # assigned after chronological sort
        "timestamp": ts,  # converted to ISO string after sort
        "channel": channel,
        "account_id": account_id,
        "campaign_id": campaign_id,
        "ring_id": ring_id,
        "campaign_step": campaign_step,
        "is_attack": is_attack,
        "is_takeover_step": is_takeover_step,
        "is_hard_negative": is_hard_negative,
        "payload": payload,
    }


def _build_campaigns(
    rng: random.Random, accounts: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    ring_plan: List[Optional[str]] = (
        [RING_ALPHA] * NUM_ALPHA + [RING_BETA] * NUM_BETA + [None] * NUM_STANDALONE
    )
    rng.shuffle(ring_plan)
    victims = rng.sample(accounts, NUM_CAMPAIGNS)

    alpha_idx = 0
    beta_idx = 0
    standalone_idx = 0
    campaigns: List[Dict[str, Any]] = []
    for idx in range(NUM_CAMPAIGNS):
        ring_id = ring_plan[idx]
        victim = victims[idx]
        if ring_id == RING_ALPHA:
            city, country, asn, ip_prefix = ALPHA_ORIGIN
            device_id = "fp_emu_%d" % (7710 + alpha_idx)
            beneficiary_id = "MULE_WIRE_%d" % rng.randint(9011, 9013)
            sim_swap = False
            alpha_idx += 1
        elif ring_id == RING_BETA:
            city, country, asn, ip_prefix = BETA_ORIGIN
            device_id = "fp_simswap_%d" % (4410 + beta_idx)
            beneficiary_id = "CRYPTO_OFFRAMP_%d" % rng.randint(881, 883)
            sim_swap = True
            beta_idx += 1
        else:
            city, country, asn, ip_prefix = rng.choice(STANDALONE_ORIGINS)
            device_id = "fp_unseen_%04d_%s" % (
                5100 + standalone_idx,
                "%06x" % rng.getrandbits(24),
            )
            beneficiary_id = "NEW_BENE_%d" % (70001 + standalone_idx * 37 + rng.randint(0, 36))
            sim_swap = rng.random() < 0.25
            standalone_idx += 1

        offset_hours = 2.0 + idx * 3.6 + rng.uniform(0.0, 0.8)
        start = BASE_TIMESTAMP + timedelta(seconds=int(offset_hours * 3600))
        campaigns.append(
            {
                "campaign_id": "ATO-%03d" % (idx + 1),
                "ring_id": ring_id,
                "account": victim,
                "origin": (city, country, asn, ip_prefix),
                "device_id": device_id,
                "beneficiary_id": beneficiary_id,
                "sim_swap_flag": sim_swap,
                "start": start,
            }
        )
    return campaigns


def _campaign_events(rng: random.Random, c: Dict[str, Any]) -> List[Dict[str, Any]]:
    acct = c["account"]
    city, country, asn, ip_prefix = c["origin"]
    ip = _ip(rng, ip_prefix)
    device_id = c["device_id"]
    start: datetime = c["start"]
    common = {"campaign_id": c["campaign_id"], "ring_id": c["ring_id"], "is_attack": True}

    def at(min_lo: int, min_hi: int) -> datetime:
        return start + timedelta(minutes=rng.randint(min_lo, min_hi), seconds=rng.randint(0, 59))

    t2 = at(4, 12)
    t3 = at(15, 28)
    t4 = at(31, 42)
    t5 = at(45, 58)

    return [
        _event(
            start,
            "login",
            acct["account_id"],
            {
                "action": "login_success_after_retries",
                "failed_attempts": rng.randint(2, 4),
                "city": city,
                "country": country,
                "asn": asn,
                "ip": ip,
                "impossible_travel_kmh": round(rng.uniform(1800.0, 6200.0), 1),
                "device_id": device_id,
            },
            campaign_step=1,
            **common,
        ),
        _event(
            t2,
            "device",
            acct["account_id"],
            {
                "action": "device_posture_change",
                "device_id": device_id,
                "is_new_device": True,
                "emulator_or_vpn": True,
                "sim_swap_flag": c["sim_swap_flag"],
                "asn": asn,
                "ip": ip,
            },
            campaign_step=2,
            **common,
        ),
        _event(
            t3,
            "support",
            acct["account_id"],
            {
                "action": "mfa_reset_and_phone_update",
                "ticket_reason": rng.choice(ATTACK_TICKET_REASONS),
                "urgency_score": round(rng.uniform(0.82, 0.98), 2),
                "recovery_channel_changed": True,
                "device_id": device_id,
            },
            campaign_step=3,
            **common,
        ),
        _event(
            t4,
            "transaction",
            acct["account_id"],
            {
                "action": "micro_test_transfer",
                "amount_usd": rng.choice((0.99, 1.00, 1.50)),
                "beneficiary_id": c["beneficiary_id"],
                "is_new_beneficiary": True,
                "device_id": device_id,
                "asn": asn,
            },
            campaign_step=4,
            **common,
        ),
        _event(
            t5,
            "transaction",
            acct["account_id"],
            {
                "action": "high_value_wire_out",
                "amount_usd": round(rng.uniform(9500.0, 24000.0), 2),
                "beneficiary_id": c["beneficiary_id"],
                "is_new_beneficiary": True,
                "device_id": device_id,
                "asn": asn,
            },
            campaign_step=5,
            is_takeover_step=True,
            **common,
        ),
    ]


def _random_ts(rng: random.Random) -> datetime:
    return BASE_TIMESTAMP + timedelta(seconds=rng.randint(0, WINDOW_HOURS * 3600 - 1))


def _hard_negative_events(
    rng: random.Random, accounts: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for i in range(NUM_HARD_NEGATIVES):
        kind = HARD_NEGATIVE_KINDS[i % len(HARD_NEGATIVE_KINDS)]
        acct = rng.choice(accounts)
        ts = _random_ts(rng)
        if kind == "legit_travel_login":
            city, country, asn, ip_prefix = rng.choice(TRAVEL_LOCATIONS)
            channel = "login"
            payload = {
                "action": "legit_travel_login",
                "travel_notice_on_file": True,
                "failed_attempts": rng.randint(0, 1),
                "city": city,
                "country": country,
                "asn": asn,
                "ip": _ip(rng, ip_prefix),
                "device_id": acct["known_device"],
            }
        elif kind == "legit_known_device_wire":
            channel = "transaction"
            payload = {
                "action": "legit_known_device_wire",
                "amount_usd": round(rng.uniform(2200.0, 5800.0), 2),
                "beneficiary_id": "SAVED_BENE_%s_%d" % (acct["account_id"][4:], rng.randint(1, 3)),
                "is_new_beneficiary": False,
                "device_id": acct["known_device"],
                "asn": acct["home_asn"],
            }
        else:
            channel = "support"
            payload = {
                "action": "legit_support",
                "ticket_reason": "statement_inquiry",
                "urgency_score": round(rng.uniform(0.10, 0.45), 2),
                "recovery_channel_changed": False,
                "device_id": acct["known_device"],
            }
        events.append(_event(ts, channel, acct["account_id"], payload, is_hard_negative=True))
    return events


def _background_events(
    rng: random.Random, accounts: List[Dict[str, Any]], count: int
) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for _ in range(count):
        channel = rng.choices(CHANNELS, weights=BACKGROUND_WEIGHTS, k=1)[0]
        acct = rng.choice(accounts)
        ts = _random_ts(rng)
        if channel == "login":
            payload = {
                "action": "login_success",
                "failed_attempts": rng.choice((0, 0, 0, 1)),
                "city": acct["home_city"],
                "country": acct["home_country"],
                "asn": acct["home_asn"],
                "ip": _ip(rng, acct["home_ip_prefix"]),
                "device_id": acct["known_device"],
            }
        elif channel == "device":
            payload = {
                "action": rng.choice(BENIGN_DEVICE_ACTIONS),
                "device_id": acct["known_device"],
                "is_new_device": False,
                "emulator_or_vpn": False,
                "sim_swap_flag": False,
                "asn": acct["home_asn"],
                "ip": _ip(rng, acct["home_ip_prefix"]),
            }
        elif channel == "support":
            payload = {
                "action": "support_contact",
                "ticket_reason": rng.choice(BENIGN_TICKET_REASONS),
                "urgency_score": round(rng.uniform(0.05, 0.45), 2),
                "recovery_channel_changed": False,
                "device_id": acct["known_device"],
            }
        else:
            amount = acct["avg_tx_usd"] * rng.lognormvariate(0.0, 0.45)
            payload = {
                "action": rng.choice(BENIGN_TX_ACTIONS),
                "amount_usd": round(max(1.0, amount), 2),
                "beneficiary_id": "MERCHANT_%04d" % rng.randint(1, 600),
                "is_new_beneficiary": False,
                "device_id": acct["known_device"],
                "asn": acct["home_asn"],
            }
        events.append(_event(ts, channel, acct["account_id"], payload))
    return events


def build_events(seed: int = SEED) -> List[Dict[str, Any]]:
    """Build the full, chronologically sorted event list (in memory)."""
    rng = random.Random(seed)
    accounts = _build_accounts(rng)
    campaigns = _build_campaigns(rng, accounts)

    events: List[Dict[str, Any]] = []
    for c in campaigns:
        events.extend(_campaign_events(rng, c))
    events.extend(_hard_negative_events(rng, accounts))
    background_count = TOTAL_EVENTS - len(events)
    events.extend(_background_events(rng, accounts, background_count))

    # Stable sort: ties keep deterministic generation order.
    events.sort(key=lambda e: e["timestamp"])
    for i, ev in enumerate(events, start=1):
        ev["event_id"] = "EVT-%04d" % i
        ev["timestamp"] = _iso(ev["timestamp"])
    if len(events) != TOTAL_EVENTS:
        raise RuntimeError("expected %d events, got %d" % (TOTAL_EVENTS, len(events)))
    return events


def _campaign_manifest(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_campaign: Dict[str, List[Dict[str, Any]]] = {}
    for ev in events:
        if ev["campaign_id"] is not None:
            by_campaign.setdefault(ev["campaign_id"], []).append(ev)
    manifest: List[Dict[str, Any]] = []
    for cid in sorted(by_campaign):
        steps = sorted(by_campaign[cid], key=lambda e: e["campaign_step"])
        takeover = steps[-1]
        manifest.append(
            {
                "campaign_id": cid,
                "ring_id": steps[0]["ring_id"],
                "account_id": steps[0]["account_id"],
                "start_timestamp": steps[0]["timestamp"],
                "takeover_timestamp": takeover["timestamp"],
                "takeover_event_id": takeover["event_id"],
                "event_ids": [e["event_id"] for e in steps],
                "device_id": steps[0]["payload"]["device_id"],
                "beneficiary_id": takeover["payload"]["beneficiary_id"],
                "takeover_amount_usd": takeover["payload"]["amount_usd"],
            }
        )
    return manifest


def generate_dataset(out_dir: Optional[Path] = None, seed: int = SEED) -> Dict[str, Any]:
    """Generate the dataset files into ``out_dir`` and return the summary dict."""
    out_path = Path(out_dir) if out_dir is not None else DEFAULT_OUT_DIR
    out_path.mkdir(parents=True, exist_ok=True)

    events = build_events(seed)
    body = "\n".join(json.dumps(ev, sort_keys=True) for ev in events) + "\n"
    data = body.encode("utf-8")
    sha256 = hashlib.sha256(data).hexdigest()

    with open(out_path / EVENTS_FILENAME, "wb") as fh:
        fh.write(data)

    attack = [e for e in events if e["is_attack"]]
    hard_neg = [e for e in events if e["is_hard_negative"]]
    manifest = _campaign_manifest(events)
    summary = {
        "seed": seed,
        "total_events": len(events),
        "total_accounts": NUM_ACCOUNTS,
        "attack_events": len(attack),
        "attack_campaigns": len(manifest),
        "takeover_steps": sum(1 for e in events if e["is_takeover_step"]),
        "ring_campaigns": {
            RING_ALPHA: sum(1 for m in manifest if m["ring_id"] == RING_ALPHA),
            RING_BETA: sum(1 for m in manifest if m["ring_id"] == RING_BETA),
            "standalone": sum(1 for m in manifest if m["ring_id"] is None),
        },
        "hard_negative_events": len(hard_neg),
        "benign_background_events": len(events) - len(attack) - len(hard_neg),
        "base_timestamp": _iso(BASE_TIMESTAMP),
        "window_hours": WINDOW_HOURS,
        "dataset_sha256": sha256,
        "campaigns": manifest,
    }
    with open(out_path / SUMMARY_FILENAME, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate the TrailGuard synthetic ATO dataset.")
    parser.add_argument("--out-dir", type=Path, default=None, help="output directory (default: <repo>/data)")
    args = parser.parse_args()
    summary = generate_dataset(args.out_dir)
    out = args.out_dir if args.out_dir is not None else DEFAULT_OUT_DIR
    print("Wrote %s and %s to %s" % (EVENTS_FILENAME, SUMMARY_FILENAME, Path(out).resolve()))
    for key in (
        "total_events",
        "attack_events",
        "attack_campaigns",
        "takeover_steps",
        "hard_negative_events",
        "benign_background_events",
        "dataset_sha256",
    ):
        print("  %-26s %s" % (key, summary[key]))
    print("  %-26s %s" % ("ring_campaigns", json.dumps(summary["ring_campaigns"], sort_keys=True)))


if __name__ == "__main__":
    main()
