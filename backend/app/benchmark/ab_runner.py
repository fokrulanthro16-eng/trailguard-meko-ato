"""Reproducible A/B benchmark: siloed baseline vs Meko shared memory.

Usage (from the repository root):
    python -m backend.app.benchmark.ab_runner [--audit-db PATH] [--no-report]

Both modes run the SAME specialists on the SAME 2,000 events with fresh state.
No network: the runner refuses to start unless DRY_RUN=true (or --allow-live).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ..agents.orchestrator import (
    ALLOW,
    BLOCK_AND_FREEZE,
    MODE_MEKO,
    MODE_SILOED,
    STEP_UP_MFA,
    Decision,
    Orchestrator,
)
from ..db.audit_store import AuditStore
from ..meko.client import MekoClient, MekoConfig

REPO_ROOT = Path(__file__).resolve().parents[3]
DATA_DIR = REPO_ROOT / "data"
DEFAULT_EVENTS_PATH = DATA_DIR / "events_2000.jsonl"
DEFAULT_SUMMARY_PATH = DATA_DIR / "dataset_summary.json"
DEFAULT_REPORT_PATH = DATA_DIR / "ab_benchmark_report.json"
DEFAULT_AUDIT_DB = DATA_DIR / "trailguard_audit.db"
RING_IDS = ("RING_ALPHA_PROXY", "RING_BETA_SIMSWAP")


class DatasetIntegrityError(RuntimeError):
    pass


def load_events(events_path: Path = DEFAULT_EVENTS_PATH,
                summary_path: Path = DEFAULT_SUMMARY_PATH) -> Tuple[List[Dict[str, Any]], str]:
    raw = Path(events_path).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    summary = json.loads(Path(summary_path).read_text(encoding="utf-8"))
    if summary.get("dataset_sha256") != digest:
        raise DatasetIntegrityError(
            "dataset sha256 %s does not match dataset_summary.json (%s)" % (digest, summary.get("dataset_sha256")))
    events = [json.loads(line) for line in raw.decode("utf-8").split("\n") if line.strip()]
    if len(events) != summary.get("total_events"):
        raise DatasetIntegrityError("event count %d != summary total_events" % len(events))
    return events, digest


def _round(x: float, n: int = 2) -> float:
    return round(float(x) + 0.0, n)


def compute_metrics(events: List[Mapping[str, Any]], decisions: List[Decision]) -> Dict[str, Any]:
    by_event = {d.event_id: d for d in decisions}

    # ---- campaigns
    campaigns: Dict[str, List[Mapping[str, Any]]] = {}
    for ev in events:
        if ev.get("is_attack"):
            campaigns.setdefault(ev["campaign_id"], []).append(ev)
    outcomes: List[Dict[str, Any]] = []
    for cid in sorted(campaigns):
        steps = sorted(campaigns[cid], key=lambda e: e["campaign_step"])
        first_block = None
        for ev in steps:
            if by_event[ev["event_id"]].decision == BLOCK_AND_FREEZE:
                first_block = ev["campaign_step"]
                break
        takeover = [e for e in steps if e.get("is_takeover_step")][0]
        prevented = by_event[takeover["event_id"]].decision == BLOCK_AND_FREEZE
        outcomes.append({
            "campaign_id": cid,
            "ring_id": steps[0]["ring_id"],
            "start": steps[0]["timestamp"],
            "first_block_step": first_block,
            "stopped_pre_takeover": first_block is not None and first_block <= 4,
            "takeover_prevented": prevented,
            "wire_usd": float(takeover["payload"]["amount_usd"]),
            "step_decisions": [by_event[e["event_id"]].decision for e in steps],
        })

    # repeat-ring campaigns = chronological #2..#5 of each ring
    repeat_ids = set()
    for ring in RING_IDS:
        ring_camps = sorted((o for o in outcomes if o["ring_id"] == ring), key=lambda o: o["start"])
        for o in ring_camps[1:]:
            repeat_ids.add(o["campaign_id"])
    for o in outcomes:
        o["is_repeat_ring"] = o["campaign_id"] in repeat_ids

    caught = [o for o in outcomes if o["first_block_step"] is not None]
    repeat_caught = [o for o in outcomes if o["is_repeat_ring"] and o["first_block_step"] is not None]
    usd_at_risk = sum(o["wire_usd"] for o in outcomes)
    usd_prevented = sum(o["wire_usd"] for o in outcomes if o["takeover_prevented"])

    # ---- benign / false positives (risk decisions; freeze holds reported separately)
    benign = [e for e in events if not e.get("is_attack")]
    hard_neg = [e for e in benign if e.get("is_hard_negative")]
    fp = [e for e in benign if by_event[e["event_id"]].flagged and not by_event[e["event_id"]].freeze_hold]
    fp_hard = [e for e in fp if e.get("is_hard_negative")]
    benign_blocks = [e for e in benign
                     if by_event[e["event_id"]].decision == BLOCK_AND_FREEZE and not by_event[e["event_id"]].freeze_hold]
    holds = [e for e in benign if by_event[e["event_id"]].freeze_hold]
    fp_by_kind: Dict[str, int] = {}
    for e in fp_hard:
        kind = e["payload"].get("action", "unknown")
        fp_by_kind[kind] = fp_by_kind.get(kind, 0) + 1

    decision_counts = {ALLOW: 0, STEP_UP_MFA: 0, BLOCK_AND_FREEZE: 0}
    for d in decisions:
        decision_counts[d.decision] += 1

    return {
        "total_events": len(events),
        "total_campaigns": len(outcomes),
        "campaigns_stopped_pre_takeover": sum(1 for o in outcomes if o["stopped_pre_takeover"]),
        "campaigns_blocked_at_step5": sum(1 for o in outcomes if o["first_block_step"] == 5),
        "takeovers_completed_step5": sum(1 for o in outcomes if not o["takeover_prevented"]),
        "usd_at_risk_total": _round(usd_at_risk),
        "usd_prevented": _round(usd_prevented),
        "usd_lost": _round(usd_at_risk - usd_prevented),
        "mean_detection_step_all": (_round(sum(o["first_block_step"] for o in caught) / len(caught), 3)
                                    if caught else None),
        "mean_detection_step_repeat_rings": (
            _round(sum(o["first_block_step"] for o in repeat_caught) / len(repeat_caught), 3)
            if repeat_caught else None),
        "repeat_ring_campaigns": len(repeat_ids),
        "step1_ring_interceptions": sum(1 for o in outcomes if o["is_repeat_ring"] and o["first_block_step"] == 1),
        "false_positives_total": len(fp),
        "false_positives_hard_negatives": len(fp_hard),
        "false_positives_hard_negatives_by_kind": dict(sorted(fp_by_kind.items())),
        "hard_negative_events": len(hard_neg),
        "benign_events": len(benign),
        "benign_block_rate_pct": _round(100.0 * len(benign_blocks) / len(benign), 3) if benign else 0.0,
        "benign_freeze_holds": len(holds),
        "decision_counts": decision_counts,
        "campaign_outcomes": [{k: v for k, v in o.items() if k != "start"} for o in outcomes],
    }


def run_mode(mode: str, events: List[Mapping[str, Any]], dataset_sha256: str,
             config: MekoConfig, audit_store: AuditStore) -> Dict[str, Any]:
    """Run one mode on fresh state and return its metrics."""
    run_id = "%s-%s" % (mode, dataset_sha256[:12])
    meko = MekoClient(config)  # fresh in-memory datapacks per mode
    audit_store.start_run(run_id, mode, dataset_sha256)
    orch = Orchestrator(mode, meko=meko if mode == MODE_MEKO else None, audit_store=audit_store, run_id=run_id)
    decisions = [orch.process(ev) for ev in events]

    metrics = compute_metrics(events, decisions)
    telemetry = meko.telemetry()
    metrics["mode"] = mode
    metrics["use_meko"] = mode == MODE_MEKO
    metrics["run_id"] = run_id
    metrics["meko_telemetry"] = telemetry
    metrics["promoted_patterns"] = [
        {k: p.get(k) for k in ("pattern_id", "ring_hint", "asn", "device_prefix", "beneficiary_prefix",
                                "source_campaign_id", "promoted_at", "pattern_sha256")}
        for p in orch.promoted_patterns
    ]
    audit_store.finalize_run(run_id, {k: v for k, v in metrics.items() if k != "campaign_outcomes"})
    ok, count, message = audit_store.verify_audit_chain(run_id)
    head, _ = audit_store.chain_head(run_id)
    metrics["audit_chain_valid"] = ok
    metrics["audit_receipt_count"] = count
    metrics["audit_chain_message"] = message
    metrics["final_receipt_sha256"] = head
    return metrics


DELTA_KEYS = (
    "campaigns_stopped_pre_takeover",
    "takeovers_completed_step5",
    "usd_prevented",
    "usd_lost",
    "mean_detection_step_all",
    "mean_detection_step_repeat_rings",
    "step1_ring_interceptions",
    "false_positives_total",
    "false_positives_hard_negatives",
    "benign_block_rate_pct",
)


def run_ab_benchmark(
    events_path: Path = DEFAULT_EVENTS_PATH,
    summary_path: Path = DEFAULT_SUMMARY_PATH,
    config: Optional[MekoConfig] = None,
    audit_store: Optional[AuditStore] = None,
    audit_db_path: Optional[Path] = None,
    report_path: Optional[Path] = DEFAULT_REPORT_PATH,
    write_report: bool = True,
    allow_live: bool = False,
) -> Dict[str, Any]:
    cfg = config if config is not None else MekoConfig.from_env()
    if not cfg.dry_run and not allow_live:
        raise RuntimeError("DRY_RUN is not true; refusing to run the benchmark against live Meko "
                           "(set DRY_RUN=true in .env or pass allow_live=True)")
    events, digest = load_events(Path(events_path), Path(summary_path))
    own_store = audit_store is None
    store = audit_store if audit_store is not None else AuditStore(audit_db_path or DEFAULT_AUDIT_DB)
    try:
        mode_a = run_mode(MODE_SILOED, events, digest, cfg, store)
        mode_b = run_mode(MODE_MEKO, events, digest, cfg, store)
    finally:
        if own_store:
            store.close()

    delta: Dict[str, Any] = {}
    for key in DELTA_KEYS:
        a, b = mode_a.get(key), mode_b.get(key)
        delta[key] = _round(b - a, 3) if isinstance(a, (int, float)) and isinstance(b, (int, float)) else None

    report = {
        "benchmark": "trailguard_ab_v1",
        "dataset": {
            "path": "data/" + Path(events_path).name,
            "sha256": digest,
            "sha256_verified": True,
            "total_events": len(events),
        },
        "dry_run": cfg.dry_run,
        "modes": {MODE_SILOED: mode_a, MODE_MEKO: mode_b},
        "delta_b_minus_a": delta,
    }
    if write_report and report_path is not None:
        Path(report_path).parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        with open(report_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    return report


def _fmt(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return "%.2f" % value
    return str(value)


def _fmt_delta(value: Optional[float]) -> str:
    if value is None:
        return ""
    if abs(value - round(value)) < 1e-9:
        return "%+d" % int(round(value))
    return "%+.2f" % value


def format_table(report: Mapping[str, Any]) -> str:
    a = report["modes"][MODE_SILOED]
    b = report["modes"][MODE_MEKO]
    d = report["delta_b_minus_a"]
    rows = [
        ("total_campaigns", a["total_campaigns"], b["total_campaigns"], None),
        ("campaigns_stopped_pre_takeover", a["campaigns_stopped_pre_takeover"], b["campaigns_stopped_pre_takeover"],
         d["campaigns_stopped_pre_takeover"]),
        ("takeovers_completed_step5", a["takeovers_completed_step5"], b["takeovers_completed_step5"],
         d["takeovers_completed_step5"]),
        ("usd_at_risk_total", a["usd_at_risk_total"], b["usd_at_risk_total"], None),
        ("usd_prevented", a["usd_prevented"], b["usd_prevented"], d["usd_prevented"]),
        ("usd_lost", a["usd_lost"], b["usd_lost"], d["usd_lost"]),
        ("mean_detection_step_all", a["mean_detection_step_all"], b["mean_detection_step_all"],
         d["mean_detection_step_all"]),
        ("mean_detection_step_repeat_rings", a["mean_detection_step_repeat_rings"],
         b["mean_detection_step_repeat_rings"], d["mean_detection_step_repeat_rings"]),
        ("step1_ring_interceptions", a["step1_ring_interceptions"], b["step1_ring_interceptions"],
         d["step1_ring_interceptions"]),
        ("false_positives_total", a["false_positives_total"], b["false_positives_total"], d["false_positives_total"]),
        ("false_positives_hard_negatives (/60)", a["false_positives_hard_negatives"],
         b["false_positives_hard_negatives"], d["false_positives_hard_negatives"]),
        ("benign_block_rate_pct", a["benign_block_rate_pct"], b["benign_block_rate_pct"], d["benign_block_rate_pct"]),
        ("benign_freeze_holds", a["benign_freeze_holds"], b["benign_freeze_holds"], None),
        ("raw_writes", a["meko_telemetry"]["raw_writes"], b["meko_telemetry"]["raw_writes"], None),
        ("raw_reads", a["meko_telemetry"]["raw_reads"], b["meko_telemetry"]["raw_reads"], None),
        ("pattern_promotions", a["meko_telemetry"]["pattern_promotions"],
         b["meko_telemetry"]["pattern_promotions"], None),
        ("pattern_reads", a["meko_telemetry"]["pattern_reads"], b["meko_telemetry"]["pattern_reads"], None),
        ("live_api_calls", a["meko_telemetry"]["live_api_calls"], b["meko_telemetry"]["live_api_calls"], None),
        ("audit_receipts", a["audit_receipt_count"], b["audit_receipt_count"], None),
        ("audit_chain_valid", a["audit_chain_valid"], b["audit_chain_valid"], None),
    ]
    headers = ("Metric", "A: siloed_baseline", "B: meko_shared_memory", "Delta (B-A)")
    cells = [headers] + [(r[0], _fmt(r[1]), _fmt(r[2]), _fmt_delta(r[3])) for r in rows]
    widths = [max(len(c[i]) for c in cells) for i in range(4)]
    sep = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def line(c: Tuple[str, ...]) -> str:
        return "| " + " | ".join(c[i].ljust(widths[i]) if i == 0 else c[i].rjust(widths[i])
                                 for i in range(4)) + " |"

    out = [sep, line(cells[0]), sep] + [line(c) for c in cells[1:]] + [sep]
    out.append("dataset_sha256        : %s" % report["dataset"]["sha256"])
    out.append("final_receipt_sha256 A: %s" % a["final_receipt_sha256"])
    out.append("final_receipt_sha256 B: %s" % b["final_receipt_sha256"])
    return "\n".join(out)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="TrailGuard A/B benchmark (siloed vs Meko shared memory)")
    parser.add_argument("--events", type=Path, default=DEFAULT_EVENTS_PATH)
    parser.add_argument("--summary", type=Path, default=DEFAULT_SUMMARY_PATH)
    parser.add_argument("--audit-db", type=Path, default=DEFAULT_AUDIT_DB)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT_PATH)
    parser.add_argument("--no-report", action="store_true", help="do not write the JSON report")
    args = parser.parse_args(argv)

    report = run_ab_benchmark(
        events_path=args.events,
        summary_path=args.summary,
        audit_db_path=args.audit_db,
        report_path=args.report,
        write_report=not args.no_report,
    )
    print("TrailGuard A/B benchmark  (DRY_RUN=%s, dataset sha256 verified)" % str(report["dry_run"]).lower())
    print(format_table(report))
    if not args.no_report:
        print("report written: %s" % args.report)
    ok = all(m["audit_chain_valid"] for m in report["modes"].values())
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
