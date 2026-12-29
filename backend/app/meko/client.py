"""Quota-safe Meko client for TrailGuard (standard library only).

Two transports behind one ``MekoClient`` facade:

* ``LocalMekoStore`` (``DRY_RUN=true``, the default): a faithful in-memory
  mirror of the two TrailGuard datapacks
    - ``ato-raw-signals``        cross-channel observations + benign trust anchors
    - ``ato-confirmed-patterns`` promoted Collective Learning threat patterns
  It never touches the network.

* ``LiveMekoTransport`` (``DRY_RUN=false`` only): Meko REST (``/datapacks``)
  and MCP JSON-RPC (``memory_add`` / ``memory_search``) over ``urllib``.
  A hard ``max_live_calls`` circuit breaker raises ``QuotaGuardError`` BEFORE
  any HTTP request once the cap is reached.

The API key is never printed, logged or included in ``repr``.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_ENV_PATH = REPO_ROOT / ".env"

RAW_DATAPACK_NAME = "ato-raw-signals"
CONFIRMED_DATAPACK_NAME = "ato-confirmed-patterns"
PLACEHOLDER_KEY = "REPLACE_WITH_YOUR_MEKO_KEY"
USER_AGENT = "trailguard-dev/1.0"
HTTP_TIMEOUT_S = 15
DEFAULT_MAX_LIVE_CALLS = 40

_TRUE = {"1", "true", "yes", "on", "y", "t"}
_FALSE = {"0", "false", "no", "off", "n", "f"}


class MekoError(RuntimeError):
    """Base class for Meko client errors."""


class QuotaGuardError(MekoError):
    """Raised before a live HTTP request once ``max_live_calls`` is reached."""


class MekoConfigError(MekoError):
    """Raised when live mode is requested with an unusable configuration."""


class MekoHttpError(MekoError):
    """HTTP error from a live Meko endpoint; ``body`` is truncated and has the API key removed."""

    def __init__(self, message: str, status: int, url: str, body: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.url = url
        self.body = body


# --------------------------------------------------------------------------- config
def load_env_file(path: Optional[Path] = None) -> Dict[str, str]:
    """Parse a ``KEY=VALUE`` .env file (no python-dotenv). Missing file -> {}."""
    env_path = Path(path) if path is not None else DEFAULT_ENV_PATH
    values: Dict[str, str] = {}
    if not env_path.is_file():
        return values
    text = env_path.read_text(encoding="utf-8-sig")
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            values[key] = value
    return values


def _parse_bool(value: Optional[str], default: bool) -> bool:
    if value is None:
        return default
    v = value.strip().lower()
    if v in _TRUE:
        return True
    if v in _FALSE:
        return False
    return default


def _parse_int(value: Optional[str], default: int) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class MekoConfig:
    api_key: str = field(default="", repr=False)
    api_base: str = "https://api.mekodata.ai/api/v1"
    mcp_url: str = "https://mcp.mekodata.ai/mcp"
    raw_datapack_id: str = ""
    confirmed_datapack_id: str = ""
    dry_run: bool = True
    max_live_calls: int = DEFAULT_MAX_LIVE_CALLS

    @classmethod
    def from_env(
        cls,
        env_path: Optional[Path] = None,
        environ: Optional[Mapping[str, str]] = None,
    ) -> "MekoConfig":
        """Load from ``.env``; process environment variables take precedence."""
        values = load_env_file(env_path)
        overrides = os.environ if environ is None else environ
        for key in (
            "MEKO_API_KEY",
            "MEKO_API_BASE",
            "MEKO_MCP_URL",
            "MEKO_RAW_DATAPACK_ID",
            "MEKO_CONFIRMED_DATAPACK_ID",
            "DRY_RUN",
            "MEKO_MAX_LIVE_CALLS",
        ):
            if key in overrides:
                values[key] = overrides[key]
        return cls(
            api_key=values.get("MEKO_API_KEY", ""),
            api_base=(values.get("MEKO_API_BASE") or cls.api_base).rstrip("/"),
            mcp_url=values.get("MEKO_MCP_URL") or cls.mcp_url,
            raw_datapack_id=values.get("MEKO_RAW_DATAPACK_ID", ""),
            confirmed_datapack_id=values.get("MEKO_CONFIRMED_DATAPACK_ID", ""),
            dry_run=_parse_bool(values.get("DRY_RUN"), True),
            max_live_calls=max(0, _parse_int(values.get("MEKO_MAX_LIVE_CALLS"), DEFAULT_MAX_LIVE_CALLS)),
        )

    @property
    def has_usable_key(self) -> bool:
        key = (self.api_key or "").strip()
        return bool(key) and key != PLACEHOLDER_KEY and key.startswith("mko_tkn_")


# --------------------------------------------------------------------------- helpers
def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


def pattern_signature(pattern: Mapping[str, Any]) -> str:
    """Stable signature of a threat pattern (dedup key)."""
    core = {
        "asn": pattern.get("asn"),
        "device_prefix": pattern.get("device_prefix"),
        "beneficiary_prefix": pattern.get("beneficiary_prefix"),
    }
    return sha256_hex(canonical_json(core))


def match_pattern(
    pattern: Mapping[str, Any],
    asn: Optional[str] = None,
    device_id: Optional[str] = None,
    beneficiary_id: Optional[str] = None,
) -> List[str]:
    """Return the list of fields on which ``pattern`` matches the given entities."""
    hits: List[str] = []
    dev_prefix = pattern.get("device_prefix")
    bene_prefix = pattern.get("beneficiary_prefix")
    if device_id and dev_prefix and str(device_id).startswith(str(dev_prefix)):
        hits.append("device_prefix")
    if beneficiary_id and bene_prefix and str(beneficiary_id).startswith(str(bene_prefix)):
        hits.append("beneficiary_prefix")
    if asn and pattern.get("asn") and asn == pattern.get("asn"):
        hits.append("asn")
    return hits


# --------------------------------------------------------------------------- local store
class LocalMekoStore:
    """In-memory mirror of the ``ato-raw-signals`` / ``ato-confirmed-patterns`` datapacks."""

    INDEX_FIELDS = ("account_id", "device_id", "asn", "beneficiary_id")

    def __init__(self) -> None:
        self.raw_signals: List[Dict[str, Any]] = []
        self.confirmed_patterns: List[Dict[str, Any]] = []
        self._raw_index: Dict[str, Dict[str, List[int]]] = {f: {} for f in self.INDEX_FIELDS}
        self._pattern_by_signature: Dict[str, Dict[str, Any]] = {}

    # ---- ato-raw-signals
    def write_raw_signal(self, record: Dict[str, Any]) -> Dict[str, Any]:
        if not record.get("account_id"):
            raise ValueError("raw signal requires account_id")
        if not record.get("timestamp"):
            raise ValueError("raw signal requires timestamp")
        stored = json.loads(json.dumps(record))  # defensive deep copy
        idx = len(self.raw_signals)
        stored.setdefault("signal_id", "SIG-%06d" % (idx + 1))
        stored["datapack"] = RAW_DATAPACK_NAME
        self.raw_signals.append(stored)
        for f in self.INDEX_FIELDS:
            value = stored.get(f)
            if value:
                self._raw_index[f].setdefault(str(value), []).append(idx)
        return dict(stored)

    def query_raw_signals(
        self,
        account_id: str,
        window_minutes: int = 120,
        now_iso: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        positions = self._raw_index["account_id"].get(account_id, [])
        records = [self.raw_signals[i] for i in positions]
        if now_iso is not None:
            now = _parse_ts(now_iso)
            start = now - timedelta(minutes=window_minutes)
            records = [r for r in records if start <= _parse_ts(r["timestamp"]) <= now]
        return [dict(r) for r in records]

    def query_raw_by(self, field_name: str, value: str) -> List[Dict[str, Any]]:
        if field_name not in self._raw_index:
            raise ValueError("unindexed field: %s" % field_name)
        return [dict(self.raw_signals[i]) for i in self._raw_index[field_name].get(value, [])]

    # ---- ato-confirmed-patterns
    def promote_confirmed_pattern(self, pattern: Dict[str, Any]) -> Dict[str, Any]:
        signature = pattern.get("signature") or pattern_signature(pattern)
        existing = self._pattern_by_signature.get(signature)
        if existing is not None:
            result = dict(existing)
            result["deduplicated"] = True
            return result
        stored = json.loads(json.dumps(pattern))
        stored["signature"] = signature
        stored["pattern_sha256"] = sha256_hex(canonical_json({k: v for k, v in stored.items() if k != "pattern_sha256"}))
        stored.setdefault("pattern_id", "PAT-" + signature[:12].upper())
        stored["datapack"] = CONFIRMED_DATAPACK_NAME
        self.confirmed_patterns.append(stored)
        self._pattern_by_signature[signature] = stored
        result = dict(stored)
        result["deduplicated"] = False
        return result

    def query_confirmed_patterns(
        self,
        asn: Optional[str] = None,
        device_id: Optional[str] = None,
        beneficiary_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for pattern in self.confirmed_patterns:
            hits = match_pattern(pattern, asn, device_id, beneficiary_id)
            if hits:
                result = dict(pattern)
                result["match_on"] = hits
                out.append(result)
        return out


# --------------------------------------------------------------------------- live transport
class LiveMekoTransport:
    """Meko REST + MCP transport. Every HTTP request passes the quota guard first."""

    def __init__(self, config: MekoConfig, client: "MekoClient") -> None:
        self.config = config
        self._client = client
        self._rpc_id = 0
        self._session_id: Optional[str] = None

    # ---- low level
    def _http(self, method: str, url: str, body: Optional[Dict[str, Any]] = None,
              extra_headers: Optional[Dict[str, str]] = None) -> Any:
        self._client._guard_live_call()  # raises QuotaGuardError BEFORE the request
        if not self.config.has_usable_key:
            raise MekoConfigError("MEKO_API_KEY is missing or still the placeholder (key not shown)")
        headers = {
            "Authorization": "Bearer " + self.config.api_key.strip(),
            "User-Agent": USER_AGENT,
            "Accept": "application/json, text/event-stream",
        }
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        self._client.live_api_calls += 1
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_S) as resp:
                session = resp.headers.get("Mcp-Session-Id")
                if session:
                    self._session_id = session
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(4096).decode("utf-8", "replace")
            except Exception:  # pragma: no cover - body is best-effort diagnostics only
                body = ""
            key = self.config.api_key.strip()
            if key:
                body = body.replace(key, "[REDACTED]")
            safe_url = url.split("?")[0]
            raise MekoHttpError("HTTP %s from %s" % (exc.code, safe_url), int(exc.code), safe_url,
                                body[:2000]) from None
        except urllib.error.URLError as exc:
            raise MekoError("network error contacting %s: %s" % (url.split("?")[0], exc.reason)) from None
        return self._decode(raw)

    @staticmethod
    def _decode(raw: str) -> Any:
        raw = raw.strip()
        if not raw:
            return None
        if raw.startswith("{") or raw.startswith("["):
            return json.loads(raw)
        last = None  # server-sent events: keep the last JSON ``data:`` line
        for line in raw.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload:
                    last = json.loads(payload)
        return last

    def _mcp(self, method: str, params: Dict[str, Any]) -> Any:
        if self._session_id is None and method != "initialize":
            self._mcp("initialize", {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "trailguard", "version": "1.0"},
            })
        self._rpc_id += 1
        headers = {"Mcp-Session-Id": self._session_id} if self._session_id else None
        reply = self._http("POST", self.config.mcp_url,
                           {"jsonrpc": "2.0", "id": self._rpc_id, "method": method, "params": params},
                           headers)
        if isinstance(reply, dict) and reply.get("error"):
            raise MekoError("MCP error on %s: %s" % (method, reply["error"].get("message", "unknown")))
        if method == "initialize" and self._session_id is None:
            self._session_id = ""  # server without sessions; do not re-initialize
        return reply.get("result") if isinstance(reply, dict) else reply

    def _tool(self, name: str, arguments: Dict[str, Any]) -> Any:
        result = self._mcp("tools/call", {"name": name, "arguments": arguments})
        if isinstance(result, dict):
            structured = result.get("structuredContent")
            if structured is not None:
                return structured
            texts = [c.get("text", "") for c in result.get("content", []) if isinstance(c, dict)]
            for text in texts:
                try:
                    return json.loads(text)
                except (TypeError, ValueError):
                    continue
        return result

    @staticmethod
    def _datapack_items(parsed: Any) -> List[Dict[str, Any]]:
        if isinstance(parsed, list):
            return [p for p in parsed if isinstance(p, dict)]
        if isinstance(parsed, dict):
            for key in ("data", "items", "datapacks"):
                if isinstance(parsed.get(key), list):
                    return [p for p in parsed[key] if isinstance(p, dict)]
        return []

    # ---- REST
    def list_datapacks(self) -> List[Dict[str, Any]]:
        self._client._guard_live_call()
        items = self._datapack_items(self._http("GET", self.config.api_base + "/datapacks"))
        return [
            {
                "datapack_id": str(i.get("datapack_id") or i.get("id") or ""),
                "datapack_name": str(i.get("datapack_name") or i.get("name") or ""),
            }
            for i in items
        ]

    # ---- datapack operations
    def _require(self, datapack_id: str, name: str) -> str:
        if not datapack_id:
            raise MekoConfigError("datapack id for %s is not configured (run tools/fetch_datapacks.ps1)" % name)
        return datapack_id

    def write(self, datapack_id: str, name: str, record: Dict[str, Any], kind: str) -> Dict[str, Any]:
        self._client._guard_live_call()  # circuit breaker first, before any other validation
        self._tool("memory_add", {
            "datapack_id": self._require(datapack_id, name),
            "agent_id": "trailguard",
            "text": "%s %s" % (kind, canonical_json(record)),
            "metadata": {"trailguard_kind": kind, "datapack_name": name},
        })
        return dict(record)

    def search(self, datapack_id: str, name: str, query: str, limit: int = 50) -> List[Dict[str, Any]]:
        self._client._guard_live_call()  # circuit breaker first, before any other validation
        result = self._tool("memory_search", {
            "datapack_id": self._require(datapack_id, name),
            "agent_id": "trailguard",
            "query": query,
            "limit": limit,
        })
        rows = result.get("results", result.get("memories", [])) if isinstance(result, dict) else (result or [])
        records: List[Dict[str, Any]] = []
        for row in rows:
            text = (row.get("memory") or row.get("text") or "") if isinstance(row, dict) else str(row)
            _, _, payload = str(text).partition(" ")
            try:
                obj = json.loads(payload)
            except ValueError:
                continue
            if isinstance(obj, dict):
                records.append(obj)
        return records


# --------------------------------------------------------------------------- facade
class MekoClient:
    """Dual-mode Meko client with telemetry counters and a live-call circuit breaker."""

    def __init__(
        self,
        config: Optional[MekoConfig] = None,
        *,
        dry_run: Optional[bool] = None,
        max_live_calls: Optional[int] = None,
    ) -> None:
        cfg = config if config is not None else MekoConfig.from_env()
        if dry_run is not None or max_live_calls is not None:
            cfg = MekoConfig(
                api_key=cfg.api_key,
                api_base=cfg.api_base,
                mcp_url=cfg.mcp_url,
                raw_datapack_id=cfg.raw_datapack_id,
                confirmed_datapack_id=cfg.confirmed_datapack_id,
                dry_run=cfg.dry_run if dry_run is None else bool(dry_run),
                max_live_calls=cfg.max_live_calls if max_live_calls is None else max(0, int(max_live_calls)),
            )
        self.config = cfg
        self.dry_run = cfg.dry_run
        self.max_live_calls = cfg.max_live_calls
        self.raw_writes = 0
        self.raw_reads = 0
        self.pattern_promotions = 0
        self.pattern_reads = 0
        self.live_api_calls = 0
        self.local = LocalMekoStore()
        self._live = None if self.dry_run else LiveMekoTransport(cfg, self)

    def __repr__(self) -> str:
        return "MekoClient(dry_run=%r, live_api_calls=%d, max_live_calls=%d)" % (
            self.dry_run, self.live_api_calls, self.max_live_calls)

    def _guard_live_call(self) -> None:
        if self.dry_run:
            raise QuotaGuardError("live call attempted while DRY_RUN=true")
        if self.live_api_calls >= self.max_live_calls:
            raise QuotaGuardError(
                "Meko live-call cap reached (%d/%d); request blocked before sending"
                % (self.live_api_calls, self.max_live_calls))

    def set_datapack_ids(self, raw_datapack_id: str, confirmed_datapack_id: str) -> None:
        """Use resolved datapack ids for this client only (in memory; ``.env`` is never modified)."""
        self.config = replace(self.config, raw_datapack_id=raw_datapack_id,
                              confirmed_datapack_id=confirmed_datapack_id)
        if self._live is not None:
            self._live.config = self.config

    # ---- datapack discovery (live only)
    def list_datapacks(self) -> List[Dict[str, Any]]:
        if self._live is None:
            return [
                {"datapack_id": "local-" + RAW_DATAPACK_NAME, "datapack_name": RAW_DATAPACK_NAME},
                {"datapack_id": "local-" + CONFIRMED_DATAPACK_NAME, "datapack_name": CONFIRMED_DATAPACK_NAME},
            ]
        return self._live.list_datapacks()

    # ---- ato-raw-signals
    def write_raw_signal(self, record: Dict[str, Any]) -> Dict[str, Any]:
        if self._live is not None:
            self._live.write(self.config.raw_datapack_id, RAW_DATAPACK_NAME, record, "raw_signal")
        stored = self.local.write_raw_signal(record)  # local mirror is kept in both modes
        self.raw_writes += 1
        return stored

    def query_raw_signals(
        self, account_id: str, window_minutes: int = 120, now_iso: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        self.raw_reads += 1
        if self._live is not None:
            rows = self._live.search(self.config.raw_datapack_id, RAW_DATAPACK_NAME, "raw_signal " + account_id)
            rows = [r for r in rows if r.get("account_id") == account_id]
            if now_iso is not None:
                now = _parse_ts(now_iso)
                start = now - timedelta(minutes=window_minutes)
                rows = [r for r in rows if r.get("timestamp") and start <= _parse_ts(r["timestamp"]) <= now]
            return rows
        return self.local.query_raw_signals(account_id, window_minutes, now_iso)

    # ---- ato-confirmed-patterns
    def promote_confirmed_pattern(self, pattern: Dict[str, Any]) -> Dict[str, Any]:
        if self._live is not None:
            self._guard_live_call()  # fail fast: do not mutate the local mirror if live is capped
        result = self.local.promote_confirmed_pattern(pattern)
        if not result.get("deduplicated"):
            if self._live is not None:
                payload = {k: v for k, v in result.items() if k != "deduplicated"}
                self._live.write(self.config.confirmed_datapack_id, CONFIRMED_DATAPACK_NAME, payload, "confirmed_pattern")
            self.pattern_promotions += 1
        return result

    def query_confirmed_patterns(
        self,
        asn: Optional[str] = None,
        device_id: Optional[str] = None,
        beneficiary_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        self.pattern_reads += 1
        if self._live is not None:
            query = " ".join(x for x in ("confirmed_pattern", asn, device_id, beneficiary_id) if x)
            out = []
            for p in self._live.search(self.config.confirmed_datapack_id, CONFIRMED_DATAPACK_NAME, query):
                hits = match_pattern(p, asn, device_id, beneficiary_id)
                if hits:
                    p = dict(p)
                    p["match_on"] = hits
                    out.append(p)
            return out
        return self.local.query_confirmed_patterns(asn, device_id, beneficiary_id)

    # ---- telemetry
    def telemetry(self) -> Dict[str, Any]:
        return {
            "dry_run": self.dry_run,
            "raw_writes": self.raw_writes,
            "raw_reads": self.raw_reads,
            "pattern_promotions": self.pattern_promotions,
            "pattern_reads": self.pattern_reads,
            "live_api_calls": self.live_api_calls,
        }
