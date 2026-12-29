"""Tamper-evident SHA-256 chained audit store for TrailGuard (pure sqlite3).

Every receipt hashes the canonical JSON of its payload concatenated with the
previous receipt hash (genesis = 64 zeros). ``verify_audit_chain`` recomputes
the chain in ``seq`` order and also compares the receipt count / head hash
recorded when the run was finalized, so modified, reordered, inserted or
deleted rows (including the last one) are detected.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DB_PATH = REPO_ROOT / "data" / "trailguard_audit.db"
GENESIS_HASH = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS benchmark_runs (
    run_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    started_at TEXT NOT NULL,
    dataset_sha256 TEXT NOT NULL,
    metrics_json TEXT
);
CREATE TABLE IF NOT EXISTS audit_receipts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    campaign_id TEXT,
    channel TEXT NOT NULL,
    action TEXT NOT NULL,
    decision TEXT NOT NULL,
    risk_score REAL NOT NULL,
    matched_channels_json TEXT NOT NULL,
    pattern_hits_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    receipt_sha256 TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_receipts_run ON audit_receipts(run_id, seq);
CREATE TABLE IF NOT EXISTS promoted_patterns (
    pattern_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    ring_hint TEXT,
    asn TEXT,
    device_prefix TEXT,
    beneficiary_prefix TEXT,
    source_campaign_id TEXT,
    promoted_at TEXT NOT NULL,
    pattern_sha256 TEXT NOT NULL,
    PRIMARY KEY (run_id, pattern_id)
);
"""


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_receipt_hash(payload: Dict[str, Any], prev_hash: str) -> str:
    return hashlib.sha256((canonical_json(payload) + prev_hash).encode("utf-8")).hexdigest()


def _receipt_payload(
    run_id: str,
    event_id: str,
    account_id: str,
    campaign_id: Optional[str],
    channel: str,
    action: str,
    decision: str,
    risk_score: float,
    matched_channels: Sequence[str],
    pattern_hits: Sequence[str],
) -> Dict[str, Any]:
    return {
        "run_id": run_id,
        "event_id": event_id,
        "account_id": account_id,
        "campaign_id": campaign_id,
        "channel": channel,
        "action": action,
        "decision": decision,
        "risk_score": float(risk_score),
        "matched_channels": list(matched_channels),
        "pattern_hits": list(pattern_hits),
    }


class AuditStore:
    def __init__(self, db_path: Union[str, Path, None] = None) -> None:
        if db_path is None:
            db_path = DEFAULT_DB_PATH
        if str(db_path) != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.db_path = str(db_path)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.executescript(SCHEMA)
        self.conn.commit()
        self._heads: Dict[str, Tuple[str, int]] = {}

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "AuditStore":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ------------------------------------------------------------------ runs
    def start_run(self, run_id: str, mode: str, dataset_sha256: str, started_at: Optional[str] = None) -> None:
        """Start (or restart from scratch) a run; previous rows of the same run_id are removed."""
        started = started_at or datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        with self.conn:
            self.conn.execute("DELETE FROM audit_receipts WHERE run_id = ?", (run_id,))
            self.conn.execute("DELETE FROM promoted_patterns WHERE run_id = ?", (run_id,))
            self.conn.execute("DELETE FROM benchmark_runs WHERE run_id = ?", (run_id,))
            self.conn.execute(
                "INSERT INTO benchmark_runs (run_id, mode, started_at, dataset_sha256, metrics_json) "
                "VALUES (?, ?, ?, ?, NULL)",
                (run_id, mode, started, dataset_sha256),
            )
        self._heads[run_id] = (GENESIS_HASH, 0)

    def finalize_run(self, run_id: str, metrics: Dict[str, Any]) -> None:
        head, count = self.chain_head(run_id)
        stored = dict(metrics)
        stored["audit_receipt_count"] = count
        stored["final_receipt_sha256"] = head
        with self.conn:
            self.conn.execute(
                "UPDATE benchmark_runs SET metrics_json = ? WHERE run_id = ?",
                (canonical_json(stored), run_id),
            )

    def chain_head(self, run_id: str) -> Tuple[str, int]:
        if run_id in self._heads:
            return self._heads[run_id]
        row = self.conn.execute(
            "SELECT receipt_sha256, (SELECT COUNT(*) FROM audit_receipts WHERE run_id = ?) "
            "FROM audit_receipts WHERE run_id = ? ORDER BY seq DESC LIMIT 1",
            (run_id, run_id),
        ).fetchone()
        head = (row[0], int(row[1])) if row else (GENESIS_HASH, 0)
        self._heads[run_id] = head
        return head

    # ------------------------------------------------------------------ receipts
    def record_receipt(
        self,
        run_id: str,
        event_id: str,
        account_id: str,
        campaign_id: Optional[str],
        channel: str,
        action: str,
        decision: str,
        risk_score: float,
        matched_channels: Sequence[str],
        pattern_hits: Sequence[str],
    ) -> str:
        prev_hash, count = self.chain_head(run_id)
        payload = _receipt_payload(run_id, event_id, account_id, campaign_id, channel, action,
                                   decision, risk_score, matched_channels, pattern_hits)
        receipt = compute_receipt_hash(payload, prev_hash)
        with self.conn:
            self.conn.execute(
                "INSERT INTO audit_receipts (run_id, event_id, account_id, campaign_id, channel, action, "
                "decision, risk_score, matched_channels_json, pattern_hits_json, prev_hash, receipt_sha256) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (run_id, event_id, account_id, campaign_id, channel, action, decision,
                 payload["risk_score"], canonical_json(payload["matched_channels"]),
                 canonical_json(payload["pattern_hits"]), prev_hash, receipt),
            )
        self._heads[run_id] = (receipt, count + 1)
        return receipt

    def record_promoted_pattern(self, run_id: str, pattern: Dict[str, Any]) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT OR IGNORE INTO promoted_patterns (pattern_id, run_id, ring_hint, asn, device_prefix, "
                "beneficiary_prefix, source_campaign_id, promoted_at, pattern_sha256) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (pattern["pattern_id"], run_id, pattern.get("ring_hint"), pattern.get("asn"),
                 pattern.get("device_prefix"), pattern.get("beneficiary_prefix"),
                 pattern.get("source_campaign_id"), pattern["promoted_at"], pattern["pattern_sha256"]),
            )

    def receipts(self, run_id: str) -> List[Dict[str, Any]]:
        cur = self.conn.execute(
            "SELECT seq, event_id, decision, risk_score, receipt_sha256 FROM audit_receipts "
            "WHERE run_id = ? ORDER BY seq", (run_id,))
        return [
            {"seq": r[0], "event_id": r[1], "decision": r[2], "risk_score": r[3], "receipt_sha256": r[4]}
            for r in cur.fetchall()
        ]

    def promoted_patterns(self, run_id: str) -> List[Dict[str, Any]]:
        cur = self.conn.execute(
            "SELECT pattern_id, ring_hint, asn, device_prefix, beneficiary_prefix, source_campaign_id, "
            "promoted_at, pattern_sha256 FROM promoted_patterns WHERE run_id = ? ORDER BY promoted_at, pattern_id",
            (run_id,))
        keys = ("pattern_id", "ring_hint", "asn", "device_prefix", "beneficiary_prefix",
                "source_campaign_id", "promoted_at", "pattern_sha256")
        return [dict(zip(keys, row)) for row in cur.fetchall()]

    # ------------------------------------------------------------------ verification
    def verify_audit_chain(self, run_id: str) -> Tuple[bool, int, str]:
        rows = self.conn.execute(
            "SELECT seq, run_id, event_id, account_id, campaign_id, channel, action, decision, risk_score, "
            "matched_channels_json, pattern_hits_json, prev_hash, receipt_sha256 "
            "FROM audit_receipts WHERE run_id = ? ORDER BY seq",
            (run_id,),
        ).fetchall()
        expected_prev = GENESIS_HASH
        count = 0
        for row in rows:
            (seq, r_run, event_id, account_id, campaign_id, channel, action, decision, risk_score,
             matched_json, hits_json, prev_hash, receipt) = row
            if prev_hash != expected_prev:
                return False, count, "chain broken at seq %d: prev_hash mismatch (row deleted, inserted or reordered)" % seq
            try:
                matched = json.loads(matched_json)
                hits = json.loads(hits_json)
            except (TypeError, ValueError):
                return False, count, "seq %d: corrupt JSON column" % seq
            payload = _receipt_payload(r_run, event_id, account_id, campaign_id, channel, action,
                                       decision, risk_score, matched, hits)
            if compute_receipt_hash(payload, prev_hash) != receipt:
                return False, count, "seq %d: receipt_sha256 mismatch (row modified)" % seq
            expected_prev = receipt
            count += 1

        run = self.conn.execute("SELECT metrics_json FROM benchmark_runs WHERE run_id = ?", (run_id,)).fetchone()
        if run is None:
            return False, count, "unknown run_id %s" % run_id
        if run[0]:
            meta = json.loads(run[0])
            if "audit_receipt_count" in meta and meta["audit_receipt_count"] != count:
                return False, count, "receipt count %d != finalized count %d (rows deleted or added)" % (
                    count, meta["audit_receipt_count"])
            if "final_receipt_sha256" in meta and meta["final_receipt_sha256"] != expected_prev:
                return False, count, "chain head does not match finalized final_receipt_sha256"
        return True, count, "ok: %d receipts verified" % count


def verify_audit_chain(store: AuditStore, run_id: str) -> Tuple[bool, int, str]:
    """Module-level convenience wrapper around ``AuditStore.verify_audit_chain``."""
    return store.verify_audit_chain(run_id)
