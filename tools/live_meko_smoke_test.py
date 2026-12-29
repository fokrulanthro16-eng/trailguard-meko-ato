"""Hard-capped live Meko smoke test for TrailGuard (Python stdlib only).

Safe by default: without ``--confirm-live`` this only prints a DRY-RUN PREVIEW of
the exact calls it would make and exits 0 without touching the network.

With ``--confirm-live`` it runs one minimal end-to-end Meko round-trip through
``backend/app/meko/client.py`` (live transport, ``QuotaGuardError`` circuit breaker):

    1. (only if the datapack ids are not in .env) GET /datapacks to resolve them in memory
    2. write synthetic login signal      -> ato-raw-signals         (MCP initialize + memory_add)
    3. write synthetic device signal     -> ato-raw-signals         (memory_add)
    4. query the signals back            <- ato-raw-signals         (memory_search)
    5. promote 1 synthetic threat pattern -> ato-confirmed-patterns (memory_add)
    6. query the pattern back            <- ato-confirmed-patterns  (memory_search)

``.env`` is only read, never written (it keeps DRY_RUN=true). The API key is never
printed or stored: every log line and the proof artifact pass through ``redact``.

Usage (from the repository root):
    python tools/live_meko_smoke_test.py                       # preview, no network
    python tools/live_meko_smoke_test.py --confirm-live        # live, <= 8 calls
    python tools/live_meko_smoke_test.py --confirm-live --max-calls 12
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.meko.client import (  # noqa: E402
    CONFIRMED_DATAPACK_NAME,
    RAW_DATAPACK_NAME,
    MekoClient,
    MekoConfig,
    MekoConfigError,
    MekoError,
    MekoHttpError,
    QuotaGuardError,
    canonical_json,
    sha256_hex,
)

DEFAULT_MAX_CALLS = 8
HARD_MAX_CALLS = 12
DEFAULT_INDEX_WAIT_SECONDS = 12.0
DEFAULT_ENV_PATH = REPO_ROOT / ".env"
DEFAULT_PROOF_PATH = REPO_ROOT / "data" / "live_meko_smoke_proof.json"
PROOF_ARTIFACT = "trailguard_live_meko_smoke_proof"
REDACTED = "[REDACTED]"
SMOKE_ASN = "AS64512"  # private-use ASN: never collides with real traffic

TOKEN_RE = re.compile(r"mko_tkn_[A-Za-z0-9_\-]+")
BEARER_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=\-]+")
SECRET_FIELD_RE = re.compile(r"(?i)(api[_-]?key|authorization|bearer|token|secret|password)")


# --------------------------------------------------------------------------- redaction
def redact(value: Any, secret_values: Iterable[str] = ()) -> Any:
    """Return a copy of ``value`` with API keys / bearer tokens removed (recursive).

    * every exact secret in ``secret_values`` (e.g. MEKO_API_KEY) -> ``[REDACTED]``
    * any ``mko_tkn_...`` token and any ``Bearer <token>`` -> ``[REDACTED]``
    * dict entries whose key looks like a credential (api_key, authorization, token...)
    """
    secrets_list = sorted({s.strip() for s in secret_values if s and len(s.strip()) >= 4}, key=len, reverse=True)

    def _walk(v: Any) -> Any:
        if isinstance(v, str):
            out = v
            for s in secrets_list:
                out = out.replace(s, REDACTED)
            out = TOKEN_RE.sub(REDACTED, out)
            return BEARER_RE.sub(lambda m: m.group(1) + REDACTED, out)
        if isinstance(v, dict):
            return {str(k): (REDACTED if SECRET_FIELD_RE.search(str(k)) else _walk(x)) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [_walk(x) for x in v]
        return v

    return _walk(value)


def assert_no_secrets(text: str, secret_values: Iterable[str] = ()) -> None:
    """Raise ``RuntimeError`` if ``text`` still contains a secret (last line of defence)."""
    for s in secret_values:
        if s and len(s.strip()) >= 4 and s.strip() in text:
            raise RuntimeError("refusing to emit output: it contains the API key")
    if TOKEN_RE.search(text):
        raise RuntimeError("refusing to emit output: it contains an mko_tkn_ token")


class SafeLog:
    """stdout logger that redacts every line before printing it."""

    def __init__(self, secret_values: Iterable[str] = ()) -> None:
        self.secret_values = [s for s in secret_values if s]
        self.lines: List[str] = []

    def __call__(self, message: str = "") -> None:
        line = redact(str(message), self.secret_values)
        self.lines.append(line)
        print(line, file=sys.stdout, flush=True)


def mask_id(value: str) -> str:
    if not value:
        return "(missing)"
    return value[:4] + "..." + value[-4:] if len(value) > 12 else "(set)"


def key_status(cfg: MekoConfig) -> str:
    key = (cfg.api_key or "").strip()
    if not key:
        return "missing"
    if not cfg.has_usable_key:
        return "placeholder or malformed (value not shown)"
    return "present, mko_tkn_ format (value not shown)"


# --------------------------------------------------------------------------- plan
def planned_calls(cfg: MekoConfig) -> List[Dict[str, str]]:
    calls: List[Dict[str, str]] = []
    if not (cfg.raw_datapack_id and cfg.confirmed_datapack_id):
        calls.append({"step": "resolve_datapacks", "method": "GET", "url": cfg.api_base + "/datapacks",
                      "purpose": "resolve datapack ids in memory (.env is not modified)"})
    calls += [
        {"step": "write_raw_signal_login", "method": "POST", "url": cfg.mcp_url,
         "purpose": "MCP initialize handshake"},
        {"step": "write_raw_signal_login", "method": "POST", "url": cfg.mcp_url,
         "purpose": "tools/call memory_add -> %s (synthetic login signal)" % RAW_DATAPACK_NAME},
        {"step": "write_raw_signal_device", "method": "POST", "url": cfg.mcp_url,
         "purpose": "tools/call memory_add -> %s (synthetic device signal)" % RAW_DATAPACK_NAME},
        {"step": "query_raw_signals", "method": "POST", "url": cfg.mcp_url,
         "purpose": "tools/call memory_search <- %s" % RAW_DATAPACK_NAME},
        {"step": "promote_confirmed_pattern", "method": "POST", "url": cfg.mcp_url,
         "purpose": "tools/call memory_add -> %s (synthetic threat pattern)" % CONFIRMED_DATAPACK_NAME},
        {"step": "query_confirmed_patterns", "method": "POST", "url": cfg.mcp_url,
         "purpose": "tools/call memory_search <- %s" % CONFIRMED_DATAPACK_NAME},
    ]
    return calls


def smoke_fixtures(run_id: str, now_iso: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    account = "ACC-SMOKE-" + run_id
    device = "fp_smoke_%s_01" % run_id
    base = {"account_id": account, "asn": SMOKE_ASN, "device_id": device, "smoke_run_id": run_id,
            "synthetic": True, "timestamp": now_iso}
    signals = [
        dict(base, signal_id="SMOKE-%s-1" % run_id, channel="login", kind="risk_signal",
             action="login_success_after_retries", failed_attempts=3, risk_score=0.62),
        dict(base, signal_id="SMOKE-%s-2" % run_id, channel="device", kind="risk_signal",
             action="device_posture_change", emulator_or_vpn=True, risk_score=0.71),
    ]
    pattern = {
        "pattern_id": "PAT-SMOKE-" + run_id.upper(),
        "ring_hint": "SMOKE_TEST_RING",
        "asn": SMOKE_ASN,
        "device_prefix": "fp_smoke_%s_" % run_id,
        "beneficiary_prefix": "SMOKE_BENE_" + run_id.upper(),
        "source_campaign_id": "SMOKE-" + run_id,
        "promoted_at": now_iso,
        "smoke_run_id": run_id,
        "synthetic": True,
    }
    return signals, pattern


def _file_sha256(path: Path) -> Optional[str]:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


# --------------------------------------------------------------------------- live run
def run_live(cfg: MekoConfig, max_calls: int, log: SafeLog, run_id: str, now_iso: str,
             index_wait_seconds: float = 0.0) -> Dict[str, Any]:
    client = MekoClient(cfg, dry_run=False, max_live_calls=max_calls)
    signals, pattern = smoke_fixtures(run_id, now_iso)
    resolved_via = "env"
    steps: List[Dict[str, Any]] = []
    stopped = False

    def resolve() -> Tuple[str, str]:
        nonlocal resolved_via
        packs = {p["datapack_name"]: p["datapack_id"] for p in client.list_datapacks()}
        missing = [n for n in (RAW_DATAPACK_NAME, CONFIRMED_DATAPACK_NAME) if not packs.get(n)]
        if missing:
            raise MekoConfigError("datapack(s) not found in this Meko account: %s" % ", ".join(missing))
        client.set_datapack_ids(packs[RAW_DATAPACK_NAME], packs[CONFIRMED_DATAPACK_NAME])
        resolved_via = "GET /datapacks"
        return "ok", "resolved %s and %s" % (RAW_DATAPACK_NAME, CONFIRMED_DATAPACK_NAME)

    def write(sig: Dict[str, Any]) -> Callable[[], Tuple[str, str]]:
        def _do() -> Tuple[str, str]:
            client.write_raw_signal(sig)
            return "ok", "wrote %s (%s)" % (sig["signal_id"], sig["channel"])
        return _do

    def _can_extra_poll(reserved_calls_after: int) -> bool:
        return index_wait_seconds > 0 and (client.live_api_calls + 1 + reserved_calls_after) <= max_calls

    def query_raw() -> Tuple[str, str]:
        if index_wait_seconds > 0:
            log("  [wait %.1fs for %s indexing...]" % (index_wait_seconds, RAW_DATAPACK_NAME))
            time.sleep(index_wait_seconds)
        rows = client.query_raw_signals(signals[0]["account_id"])
        found = {r.get("signal_id") for r in rows} & {s["signal_id"] for s in signals}
        if not rows and _can_extra_poll(reserved_calls_after=2):
            poll_wait = min(8.0, max(2.0, index_wait_seconds / 2.0))
            log("  [0 rows returned; waiting %.1fs for 1 extra poll...]" % poll_wait)
            time.sleep(poll_wait)
            rows = client.query_raw_signals(signals[0]["account_id"])
            found = {r.get("signal_id") for r in rows} & {s["signal_id"] for s in signals}
        return ("ok" if len(found) == len(signals) else "not_found",
                "read back %d/%d synthetic signals (%d rows)" % (len(found), len(signals), len(rows)))

    def promote() -> Tuple[str, str]:
        result = client.promote_confirmed_pattern(pattern)
        return "ok", "promoted %s (sha256 %s...)" % (pattern["pattern_id"], str(result.get("pattern_sha256"))[:16])

    def query_pattern() -> Tuple[str, str]:
        if index_wait_seconds > 0:
            log("  [wait %.1fs for %s indexing...]" % (index_wait_seconds, CONFIRMED_DATAPACK_NAME))
            time.sleep(index_wait_seconds)
        rows = client.query_confirmed_patterns(asn=SMOKE_ASN, device_id=pattern["device_prefix"] + "01")
        hit = [r for r in rows if r.get("pattern_id") == pattern["pattern_id"]]
        if not rows and _can_extra_poll(reserved_calls_after=0):
            poll_wait = min(8.0, max(2.0, index_wait_seconds / 2.0))
            log("  [0 rows returned; waiting %.1fs for 1 extra poll...]" % poll_wait)
            time.sleep(poll_wait)
            rows = client.query_confirmed_patterns(asn=SMOKE_ASN, device_id=pattern["device_prefix"] + "01")
            hit = [r for r in rows if r.get("pattern_id") == pattern["pattern_id"]]
        return ("ok" if hit else "not_found",
                "read back %d/1 promoted pattern (%d rows)" % (min(len(hit), 1), len(rows)))

    plan: List[Tuple[str, Callable[[], Tuple[str, str]]]] = []
    if not (cfg.raw_datapack_id and cfg.confirmed_datapack_id):
        plan.append(("resolve_datapacks", resolve))
    plan += [
        ("write_raw_signal_login", write(signals[0])),
        ("write_raw_signal_device", write(signals[1])),
        ("query_raw_signals", query_raw),
        ("promote_confirmed_pattern", promote),
        ("query_confirmed_patterns", query_pattern),
    ]

    for name, fn in plan:
        entry: Dict[str, Any] = {"step": name}
        if stopped:
            entry.update(status="skipped", detail="skipped after an earlier failure (quota preserved)",
                         calls_used=0, latency_ms=0.0)
            steps.append(entry)
            log("  %-26s SKIPPED" % name)
            continue
        before = client.live_api_calls
        t0 = time.perf_counter()
        try:
            status, detail = fn()
            entry.update(status=status, detail=detail)
        except QuotaGuardError as exc:
            entry.update(status="quota_blocked", detail=str(exc))
            stopped = True
        except MekoHttpError as exc:
            entry.update(status="http_error", http_status=exc.status, endpoint=exc.url,
                         error_body=exc.body, detail=str(exc))
            stopped = True
        except MekoConfigError as exc:
            entry.update(status="config_error", detail=str(exc))
            stopped = True
        except MekoError as exc:
            entry.update(status="error", detail=str(exc))
            stopped = True
        except Exception as exc:  # malformed response etc.: report the type only
            entry.update(status="error", detail="%s while processing the response" % type(exc).__name__)
            stopped = True
        entry["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        entry["calls_used"] = client.live_api_calls - before
        entry = redact(entry, log.secret_values)
        steps.append(entry)
        log("  %-26s %-13s calls=%d  latency=%.1fms  %s"
            % (name, entry["status"].upper(), entry["calls_used"], entry["latency_ms"], entry["detail"]))
        if entry["status"] == "http_error":
            log("    HTTP %s from %s" % (entry["http_status"], entry["endpoint"]))
            log("    response body (redacted): %s" % (entry.get("error_body") or "(empty)"))

    return {
        "datapacks": {
            RAW_DATAPACK_NAME: client.config.raw_datapack_id or None,
            CONFIRMED_DATAPACK_NAME: client.config.confirmed_datapack_id or None,
            "resolved_via": resolved_via,
        },
        "steps": steps,
        "live_api_calls_used": client.live_api_calls,
        "total_latency_ms": round(sum(float(s.get("latency_ms", 0.0)) for s in steps), 2),
        "overall_status": "pass" if steps and all(s["status"] == "ok" for s in steps) else "fail",
    }


def build_proof(cfg: MekoConfig, env_dry_run: bool, max_calls: int, run_id: str, now_iso: str,
                result: Dict[str, Any], env_unchanged: bool, secret_values: Iterable[str]) -> Dict[str, Any]:
    proof = {
        "artifact": PROOF_ARTIFACT,
        "version": 1,
        "timestamp_utc": now_iso,
        "smoke_run_id": run_id,
        "mode": "live",
        "endpoints": {"api_base": cfg.api_base, "mcp_url": cfg.mcp_url},
        "datapacks": result["datapacks"],
        "max_calls": max_calls,
        "hard_cap": HARD_MAX_CALLS,
        "planned_calls": len(planned_calls(cfg)),
        "live_api_calls_used": result["live_api_calls_used"],
        "total_latency_ms": result.get("total_latency_ms", 0.0),
        "steps": result["steps"],
        "overall_status": result["overall_status"],
        "env_file_unchanged": env_unchanged,
        "env_dry_run": env_dry_run,
        "contains_credentials": False,
    }
    proof = redact(proof, secret_values)
    proof["proof_sha256"] = sha256_hex(canonical_json(proof))
    return proof


def proof_payload_sha256(proof: Dict[str, Any]) -> str:
    """Recompute ``proof_sha256`` (canonical JSON of the proof without that field)."""
    return sha256_hex(canonical_json({k: v for k, v in proof.items() if k != "proof_sha256"}))


def write_proof(path: Path, proof: Dict[str, Any], secret_values: Iterable[str]) -> None:
    text = json.dumps(proof, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    assert_no_secrets(text, secret_values)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


# --------------------------------------------------------------------------- CLI
def _max_calls_arg(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be an integer") from None
    if n < 1 or n > HARD_MAX_CALLS:
        raise argparse.ArgumentTypeError("must be between 1 and %d (hard quota cap), got %d" % (HARD_MAX_CALLS, n))
    return n


def _index_wait_arg(value: str) -> float:
    try:
        secs = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number") from None
    if secs < 0 or secs > 60:
        raise argparse.ArgumentTypeError("must be between 0 and 60 seconds, got %s" % value)
    return secs


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Hard-capped live Meko smoke test (preview only unless --confirm-live is given).")
    parser.add_argument("--confirm-live", action="store_true",
                        help="actually call the live Meko API (otherwise: dry-run preview, no network)")
    parser.add_argument("--max-calls", type=_max_calls_arg, default=DEFAULT_MAX_CALLS,
                        help="live HTTP call cap passed to MekoClient (default %d, max %d)"
                             % (DEFAULT_MAX_CALLS, HARD_MAX_CALLS))
    parser.add_argument("--index-wait-seconds", type=_index_wait_arg, default=None,
                        help="seconds to wait after writes before searching (default 12 live, 0 dry-run/tests)")
    parser.add_argument("--env", type=Path, default=DEFAULT_ENV_PATH, help="path to .env (read-only)")
    parser.add_argument("--proof", type=Path, default=DEFAULT_PROOF_PATH, help="redacted proof JSON output path")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)  # invalid --max-calls exits 2 here, before anything else
    cfg = MekoConfig.from_env(args.env)
    log = SafeLog([cfg.api_key])
    calls = planned_calls(cfg)

    log("TrailGuard live Meko smoke test")
    log("  .env                    : %s (read-only, DRY_RUN=%s)" % (args.env, str(cfg.dry_run).lower()))
    log("  MEKO_API_KEY            : %s" % key_status(cfg))
    log("  %-23s : %s" % (RAW_DATAPACK_NAME, mask_id(cfg.raw_datapack_id)))
    log("  %-23s : %s" % (CONFIRMED_DATAPACK_NAME, mask_id(cfg.confirmed_datapack_id)))
    log("  call cap (--max-calls)  : %d (hard maximum %d)" % (args.max_calls, HARD_MAX_CALLS))
    log("  planned live calls      : %d" % len(calls))
    for i, c in enumerate(calls, start=1):
        log("    %d. %-4s %s  [%s] %s" % (i, c["method"], c["url"], c["step"], c["purpose"]))

    if not args.confirm_live:
        log("")
        log("DRY-RUN PREVIEW: no network request was made (live_api_calls_used=0); no proof written.")
        log("To run live:  python tools/live_meko_smoke_test.py --confirm-live --max-calls %d" % args.max_calls)
        return 0

    if not cfg.has_usable_key:
        log("REFUSED: MEKO_API_KEY is %s; put a real mko_tkn_ key in %s" % (key_status(cfg), args.env))
        return 2
    if len(calls) > args.max_calls:
        log("REFUSED: the round-trip needs %d calls but --max-calls is %d; nothing was sent"
            % (len(calls), args.max_calls))
        return 2

    env_before = _file_sha256(args.env)
    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    run_id = secrets.token_hex(4)
    index_wait = (args.index_wait_seconds if args.index_wait_seconds is not None
                  else (0.0 if "unittest" in sys.modules else DEFAULT_INDEX_WAIT_SECONDS))
    log("")
    log("LIVE RUN %s (cap %d calls, index wait %.1fs)" % (run_id, args.max_calls, index_wait))
    result = run_live(cfg, args.max_calls, log, run_id, now_iso, index_wait_seconds=index_wait)
    env_unchanged = env_before == _file_sha256(args.env)
    proof = build_proof(cfg, cfg.dry_run, args.max_calls, run_id, now_iso, result, env_unchanged, log.secret_values)
    write_proof(args.proof, proof, log.secret_values)
    log("")
    log("overall_status      : %s" % proof["overall_status"].upper())
    log("live_api_calls_used : %d / %d" % (proof["live_api_calls_used"], args.max_calls))
    log(".env unchanged      : %s" % ("yes" if env_unchanged else "NO"))
    log("proof written       : %s (sha256 %s)" % (args.proof, proof["proof_sha256"]))
    return 0 if proof["overall_status"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
