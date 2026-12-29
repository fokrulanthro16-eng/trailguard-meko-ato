"""+1 Orchestrator / Policy Gatekeeper for TrailGuard.

Runs the SAME four specialist agents in two explicit modes:

* ``siloed_baseline`` (use_meko=False): each event is scored in isolation from
  its specialist's ``base_score``. Trust claims cannot be verified, no
  cross-channel memory, no confirmed patterns.
* ``meko_shared_memory`` (use_meko=True): every non-trivial risk signal and
  every benign trust anchor is written to ``ato-raw-signals``; the 120-minute
  account window drives cross-channel correlation and trust verification;
  ``ato-confirmed-patterns`` provides Collective Learning hits; multi-channel
  blocks promote reusable threat signatures.

Both modes share the decision tiers, account freeze handling and the
chained SHA-256 audit receipts for every STEP_UP_MFA / BLOCK_AND_FREEZE.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ..db.audit_store import AuditStore
from ..meko.client import MekoClient
from .specialists import SpecialistAgent, default_specialists, is_trusted_device

MODE_SILOED = "siloed_baseline"
MODE_MEKO = "meko_shared_memory"
MODES = (MODE_SILOED, MODE_MEKO)

ALLOW = "ALLOW"
STEP_UP_MFA = "STEP_UP_MFA"
BLOCK_AND_FREEZE = "BLOCK_AND_FREEZE"
STEP_UP_THRESHOLD = 0.45
BLOCK_THRESHOLD = 0.75

CORRELATION_WINDOW_MIN = 120
RISK_SIGNAL_MIN = 0.20          # base score at which an event is a stored risk signal
CORRELATION_STEP = 0.20         # added per additional distinct risk channel
PATTERN_STRONG_WEIGHT = 0.40    # device-prefix / beneficiary-prefix hit
PATTERN_ASN_WEIGHT = 0.25       # ASN-only hit
TRUST_DISCOUNT = 0.20           # multiplier when benign trust context is verified
MIN_PROMOTION_CHANNELS = 2
FREEZE_HOLD_MIN = 120           # outbound money movement held this long after a block

_FAMILY_DEVICE_RE = re.compile(r"^(fp_[a-z]+_)(\d{2})\d+$")


def decision_tier(score: float) -> str:
    if score >= BLOCK_THRESHOLD:
        return BLOCK_AND_FREEZE
    if score >= STEP_UP_THRESHOLD:
        return STEP_UP_MFA
    return ALLOW


def device_prefix_of(device_id: str) -> str:
    """``fp_emu_7710`` -> ``fp_emu_77``; non-family devices are kept exact."""
    m = _FAMILY_DEVICE_RE.match(device_id)
    return m.group(1) + m.group(2) if m else device_id


def beneficiary_prefix_of(beneficiary_id: str) -> str:
    """``MULE_WIRE_9011`` -> ``MULE_WIRE_901`` (drop the last digit of the payee number)."""
    return beneficiary_id[:-1] if beneficiary_id and beneficiary_id[-1].isdigit() else beneficiary_id


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


@dataclass
class Decision:
    event_id: str
    account_id: str
    timestamp: str
    channel: str
    action: str
    mode: str
    base_score: float
    risk_score: float
    decision: str
    reasons: List[str] = field(default_factory=list)
    matched_channels: List[str] = field(default_factory=list)
    pattern_hits: List[str] = field(default_factory=list)
    trust_signals: List[str] = field(default_factory=list)
    trust_verified: bool = False
    freeze_hold: bool = False
    promoted_pattern_id: Optional[str] = None
    receipt_sha256: Optional[str] = None

    @property
    def flagged(self) -> bool:
        return self.decision != ALLOW


class Orchestrator:
    def __init__(
        self,
        mode: str,
        meko: Optional[MekoClient] = None,
        audit_store: Optional[AuditStore] = None,
        run_id: Optional[str] = None,
        specialists: Optional[Mapping[str, SpecialistAgent]] = None,
    ) -> None:
        if mode not in MODES:
            raise ValueError("unknown mode %r (expected one of %s)" % (mode, ", ".join(MODES)))
        self.mode = mode
        self.use_meko = mode == MODE_MEKO
        if self.use_meko and meko is None:
            raise ValueError("meko_shared_memory mode requires a MekoClient")
        self.meko = meko if self.use_meko else None
        self.audit = audit_store
        self.run_id = run_id or mode
        self.specialists = dict(specialists) if specialists is not None else default_specialists()
        self.frozen_until: Dict[str, datetime] = {}
        self.promoted_patterns: List[Dict[str, Any]] = []

    # ------------------------------------------------------------------ public
    def process(self, event: Mapping[str, Any]) -> Decision:
        channel = event["channel"]
        account_id = event["account_id"]
        ts_iso = event["timestamp"]
        ts = _parse_ts(ts_iso)
        payload = event.get("payload", {})
        agent = self.specialists[channel]

        window: List[Dict[str, Any]] = []
        context: Optional[Dict[str, Any]] = None
        if self.use_meko:
            window = self.meko.query_raw_signals(account_id, CORRELATION_WINDOW_MIN, ts_iso)
            context = {
                "known_asns": sorted({s["asn"] for s in window if s.get("kind") == "trust" and s.get("asn")}),
            }
        assessment = agent.assess(event, context)
        score = assessment.base_score
        reasons = list(assessment.reasons)
        is_risk = assessment.base_score >= RISK_SIGNAL_MIN
        matched_channels = [channel] if is_risk else []
        pattern_hits: List[str] = []
        trust_verified = False
        prior_risk = [s for s in window if s.get("kind") == "risk"]

        if self.use_meko:
            # Cross-channel correlation over ato-raw-signals.
            if is_risk:
                matched_channels = sorted({s["channel"] for s in prior_risk} | {channel})
                if len(matched_channels) >= 2:
                    score += CORRELATION_STEP * (len(matched_channels) - 1)
                    reasons.append("cross_channel_correlation_%d" % len(matched_channels))
            # Collective Learning: ato-confirmed-patterns.
            ents = assessment.extracted_entities
            hits = self.meko.query_confirmed_patterns(
                asn=ents.get("asn"), device_id=ents.get("device_id"), beneficiary_id=ents.get("beneficiary_id"))
            if hits:
                strong = any(set(h["match_on"]) & {"device_prefix", "beneficiary_prefix"} for h in hits)
                score += PATTERN_STRONG_WEIGHT if strong else PATTERN_ASN_WEIGHT
                pattern_hits = sorted({h["pattern_id"] for h in hits})
                reasons.append("confirmed_pattern_hit_%s" % ("strong" if strong else "asn"))
            # Benign trust verification: claim + clean shared memory + no pattern hit.
            if assessment.benign_trust_signals and not prior_risk and not hits:
                trust_verified = True
                score *= TRUST_DISCOUNT
                reasons.append("verified_trust_context")

        score = round(max(0.0, min(1.0, score)), 4)
        decision = decision_tier(score)

        freeze_hold = False
        frozen = account_id in self.frozen_until and ts <= self.frozen_until[account_id]
        if decision == BLOCK_AND_FREEZE:
            self.frozen_until[account_id] = ts + timedelta(minutes=FREEZE_HOLD_MIN)
        elif frozen and channel == "transaction":
            decision = BLOCK_AND_FREEZE
            freeze_hold = True
            reasons.append("account_frozen_outbound_hold")

        result = Decision(
            event_id=event["event_id"],
            account_id=account_id,
            timestamp=ts_iso,
            channel=channel,
            action=str(payload.get("action", "")),
            mode=self.mode,
            base_score=assessment.base_score,
            risk_score=score,
            decision=decision,
            reasons=reasons,
            matched_channels=matched_channels,
            pattern_hits=pattern_hits,
            trust_signals=list(assessment.benign_trust_signals),
            trust_verified=trust_verified,
            freeze_hold=freeze_hold,
        )

        if self.use_meko:
            current = None
            if is_risk or assessment.benign_trust_signals:
                current = self.meko.write_raw_signal({
                    "event_id": result.event_id,
                    "account_id": account_id,
                    "timestamp": ts_iso,
                    "channel": channel,
                    "action": result.action,
                    "kind": "risk" if is_risk and not trust_verified else "trust",
                    "base_score": assessment.base_score,
                    "risk_score": score,
                    "reasons": list(assessment.reasons),
                    "trust_signals": list(assessment.benign_trust_signals),
                    "device_id": assessment.extracted_entities.get("device_id"),
                    "asn": assessment.extracted_entities.get("asn"),
                    "beneficiary_id": assessment.extracted_entities.get("beneficiary_id"),
                })
            if (decision == BLOCK_AND_FREEZE and not freeze_hold
                    and len(matched_channels) >= MIN_PROMOTION_CHANNELS and current is not None):
                result.promoted_pattern_id = self._promote(event, prior_risk + [current], matched_channels)

        if self.audit is not None and decision != ALLOW:
            result.receipt_sha256 = self.audit.record_receipt(
                run_id=self.run_id,
                event_id=result.event_id,
                account_id=account_id,
                campaign_id=event.get("campaign_id"),
                channel=channel,
                action=result.action,
                decision=decision,
                risk_score=score,
                matched_channels=matched_channels,
                pattern_hits=pattern_hits,
            )
        return result

    # ------------------------------------------------------------------ promotion
    @staticmethod
    def _latest(signals: List[Dict[str, Any]], key: str, untrusted_device: bool = False) -> Optional[str]:
        for s in reversed(signals):
            value = s.get(key)
            if not value:
                continue
            if untrusted_device and is_trusted_device(value):
                continue
            return str(value)
        return None

    def _promote(self, event: Mapping[str, Any], signals: List[Dict[str, Any]],
                 matched_channels: List[str]) -> Optional[str]:
        risk_signals = [s for s in signals if s.get("kind") == "risk"]
        asn = self._latest(risk_signals, "asn")
        device = self._latest(risk_signals, "device_id", untrusted_device=True)
        bene = self._latest(risk_signals, "beneficiary_id")
        if not device and not bene:
            return None
        device_prefix = device_prefix_of(device) if device else None
        family = "_".join(device.split("_")[:2]) if device else "payee"
        pattern = {
            "asn": asn,
            "device_prefix": device_prefix,
            "beneficiary_prefix": beneficiary_prefix_of(bene) if bene else None,
            "ring_hint": "%s@%s" % (family, asn or "any_asn"),
            "campaign_signature": ">".join(s["channel"] for s in risk_signals),
            "matched_channels": list(matched_channels),
            "source_campaign_id": event.get("campaign_id"),
            "source_event_id": event["event_id"],
            "source_account_id": event["account_id"],
            "promoted_at": event["timestamp"],
        }
        stored = self.meko.promote_confirmed_pattern(pattern)
        if not stored.get("deduplicated"):
            self.promoted_patterns.append(stored)
            if self.audit is not None:
                self.audit.record_promoted_pattern(self.run_id, stored)
        return stored["pattern_id"]


def run_events(orchestrator: Orchestrator, events: List[Mapping[str, Any]]) -> List[Decision]:
    return [orchestrator.process(ev) for ev in events]


def summarize_decisions(decisions: List[Decision]) -> Dict[str, int]:
    out: Dict[str, int] = {ALLOW: 0, STEP_UP_MFA: 0, BLOCK_AND_FREEZE: 0}
    for d in decisions:
        out[d.decision] += 1
    return out


__all__: Tuple[str, ...] = (
    "ALLOW", "STEP_UP_MFA", "BLOCK_AND_FREEZE", "MODE_SILOED", "MODE_MEKO", "MODES",
    "Decision", "Orchestrator", "decision_tier", "device_prefix_of", "beneficiary_prefix_of",
    "run_events", "summarize_decisions",
)
