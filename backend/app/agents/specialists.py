"""Four deterministic, zero-API specialist channel agents for TrailGuard.

Each agent scores ONE event of its channel and returns a ``SpecialistAssessment``:
  * ``base_score``             - additive single-event risk in [0, 1]
  * ``reasons``                - human-readable risk factors that fired
  * ``extracted_entities``     - entities usable for memory / pattern lookups
  * ``benign_trust_signals``   - benign context the event *claims* (travel
                                  notice, trusted device heartbeat, saved payee)

Trust signals never lower ``base_score`` here: whether they can be trusted is
decided by the orchestrator (only Meko shared memory can verify them).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple

TRUSTED_DEVICE_PREFIX = "dev_trusted_"

# Login weights
W_FAILED_BASE = 0.10          # >= 2 failed attempts
W_FAILED_EXTRA = 0.05         # per extra failed attempt (capped at 5)
W_IMPOSSIBLE_TRAVEL = 0.25    # impossible_travel_kmh >= 900
W_UNRECOGNIZED_DEVICE = 0.15
W_OUT_OF_REGION = 0.45        # login geolocated outside the home region (travel)
W_UNFAMILIAR_ASN = 0.10       # only when memory provides known ASNs
IMPOSSIBLE_TRAVEL_KMH = 900.0

# Device weights
W_NEW_DEVICE = 0.20
W_EMULATOR_VPN = 0.25
W_SIM_SWAP = 0.30

# Support weights
W_MFA_RESET = 0.30
W_RECOVERY_CHANGED = 0.20
W_HIGH_URGENCY = 0.15
HIGH_URGENCY = 0.75
BENIGN_SUPPORT_REASONS = ("statement_inquiry", "general_faq")

# Transaction weights
W_MICRO_TEST = 0.35
W_LARGE_TRANSFER = 0.45
W_HIGH_VALUE_NEW_BENE = 0.20
MICRO_MIN_USD = 0.50
MICRO_MAX_USD = 2.00
LARGE_TRANSFER_USD = 2000.0
HIGH_VALUE_USD = 5000.0


@dataclass(frozen=True)
class SpecialistAssessment:
    channel: str
    base_score: float
    reasons: Tuple[str, ...] = field(default_factory=tuple)
    extracted_entities: Dict[str, Optional[str]] = field(default_factory=dict)
    benign_trust_signals: Tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "channel": self.channel,
            "base_score": self.base_score,
            "reasons": list(self.reasons),
            "extracted_entities": dict(self.extracted_entities),
            "benign_trust_signals": list(self.benign_trust_signals),
        }


def is_trusted_device(device_id: Optional[str]) -> bool:
    return bool(device_id) and str(device_id).startswith(TRUSTED_DEVICE_PREFIX)


def _clamp(score: float) -> float:
    return round(max(0.0, min(1.0, score)), 4)


def _entities(payload: Mapping[str, Any]) -> Dict[str, Optional[str]]:
    return {
        "device_id": payload.get("device_id"),
        "asn": payload.get("asn"),
        "beneficiary_id": payload.get("beneficiary_id"),
        "ip": payload.get("ip"),
    }


class SpecialistAgent:
    channel = ""

    def assess(self, event: Mapping[str, Any], context: Optional[Mapping[str, Any]] = None) -> SpecialistAssessment:
        raise NotImplementedError


class LoginAgent(SpecialistAgent):
    channel = "login"

    def assess(self, event: Mapping[str, Any], context: Optional[Mapping[str, Any]] = None) -> SpecialistAssessment:
        p = event.get("payload", {})
        score = 0.0
        reasons: List[str] = []
        trust: List[str] = []
        device_id = p.get("device_id")
        trusted = is_trusted_device(device_id)

        failed = int(p.get("failed_attempts") or 0)
        if failed >= 2:
            score += W_FAILED_BASE + W_FAILED_EXTRA * (min(failed, 5) - 2)
            reasons.append("failed_attempts=%d" % failed)
        kmh = float(p.get("impossible_travel_kmh") or 0.0)
        if kmh >= IMPOSSIBLE_TRAVEL_KMH:
            score += W_IMPOSSIBLE_TRAVEL
            reasons.append("impossible_travel_%dkmh" % int(kmh))
        if device_id and not trusted:
            score += W_UNRECOGNIZED_DEVICE
            reasons.append("unrecognized_device")
        if "travel_notice_on_file" in p:
            score += W_OUT_OF_REGION
            reasons.append("out_of_region_login_%s" % (p.get("country") or "unknown"))
            if p.get("travel_notice_on_file") is True and trusted:
                trust.append("travel_notice_on_file_known_device")
        known_asns = (context or {}).get("known_asns") or ()
        if known_asns and p.get("asn") and p.get("asn") not in known_asns and not trust:
            score += W_UNFAMILIAR_ASN
            reasons.append("unfamiliar_asn")
        return SpecialistAssessment(self.channel, _clamp(score), tuple(reasons), _entities(p), tuple(trust))


class DeviceAgent(SpecialistAgent):
    channel = "device"

    def assess(self, event: Mapping[str, Any], context: Optional[Mapping[str, Any]] = None) -> SpecialistAssessment:
        p = event.get("payload", {})
        score = 0.0
        reasons: List[str] = []
        trust: List[str] = []
        if p.get("is_new_device") is True:
            score += W_NEW_DEVICE
            reasons.append("new_device")
        if p.get("emulator_or_vpn") is True:
            score += W_EMULATOR_VPN
            reasons.append("emulator_or_vpn")
        if p.get("sim_swap_flag") is True:
            score += W_SIM_SWAP
            reasons.append("sim_swap")
        if (p.get("action") == "device_heartbeat" and is_trusted_device(p.get("device_id"))
                and not p.get("is_new_device") and not p.get("emulator_or_vpn")):
            trust.append("trusted_device_heartbeat")
        return SpecialistAssessment(self.channel, _clamp(score), tuple(reasons), _entities(p), tuple(trust))


class SupportAgent(SpecialistAgent):
    channel = "support"

    def assess(self, event: Mapping[str, Any], context: Optional[Mapping[str, Any]] = None) -> SpecialistAssessment:
        p = event.get("payload", {})
        score = 0.0
        reasons: List[str] = []
        trust: List[str] = []
        if p.get("action") == "mfa_reset_and_phone_update":
            score += W_MFA_RESET
            reasons.append("mfa_reset_and_phone_update")
        if p.get("recovery_channel_changed") is True:
            score += W_RECOVERY_CHANGED
            reasons.append("recovery_channel_changed")
        urgency = float(p.get("urgency_score") or 0.0)
        if urgency >= HIGH_URGENCY:
            score += W_HIGH_URGENCY
            reasons.append("high_urgency_%.2f" % urgency)
        if (p.get("ticket_reason") in BENIGN_SUPPORT_REASONS and not p.get("recovery_channel_changed")
                and is_trusted_device(p.get("device_id"))):
            trust.append("benign_support_intent_known_device")
        return SpecialistAssessment(self.channel, _clamp(score), tuple(reasons), _entities(p), tuple(trust))


class TransactionAgent(SpecialistAgent):
    channel = "transaction"

    def assess(self, event: Mapping[str, Any], context: Optional[Mapping[str, Any]] = None) -> SpecialistAssessment:
        p = event.get("payload", {})
        score = 0.0
        reasons: List[str] = []
        trust: List[str] = []
        amount = float(p.get("amount_usd") or 0.0)
        new_bene = p.get("is_new_beneficiary") is True
        if new_bene and MICRO_MIN_USD <= amount <= MICRO_MAX_USD:
            score += W_MICRO_TEST
            reasons.append("micro_test_transfer_new_beneficiary")
        if amount >= LARGE_TRANSFER_USD:
            score += W_LARGE_TRANSFER
            reasons.append("large_outbound_transfer_%d" % int(amount))
            if new_bene and amount >= HIGH_VALUE_USD:
                score += W_HIGH_VALUE_NEW_BENE
                reasons.append("high_value_to_new_beneficiary")
            elif not new_bene and is_trusted_device(p.get("device_id")):
                trust.append("saved_beneficiary_known_device")
        return SpecialistAssessment(self.channel, _clamp(score), tuple(reasons), _entities(p), tuple(trust))


def default_specialists() -> Dict[str, SpecialistAgent]:
    agents: List[SpecialistAgent] = [LoginAgent(), DeviceAgent(), SupportAgent(), TransactionAgent()]
    return {a.channel: a for a in agents}
