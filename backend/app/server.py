"""TrailGuard Phase 3 HTTP API + dashboard server (Python stdlib only).

Usage (from the repository root):
    python -m backend.app.server [--host 127.0.0.1] [--port 8765] [--quiet]

Endpoints (GET / HEAD):
    /api/health                      service + DRY_RUN + artifact status
    /api/benchmark[?mode=a|b|...]    A/B report (data/ab_benchmark_report.json)
    /api/campaigns[?mode=a|b|...]    campaign manifest + per-mode outcomes + 3D graph
    /api/audit/verify[?run_id=...]   re-verifies the SHA-256 receipt chains in SQLite
    /                                frontend/index.html (static files from frontend/)

The server is read-only and offline: it serves precomputed artifacts
(``dataset_summary.json``, ``ab_benchmark_report.json``, ``trailguard_audit.db``),
never reads ``events_2000.jsonl`` and never calls the Meko API.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional
from urllib.parse import parse_qs, unquote, urlsplit

from .db.audit_store import AuditStore, _receipt_payload, compute_receipt_hash
from .meko.client import MekoConfig, match_pattern

REPO_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = REPO_ROOT / "data"
FRONTEND_DIR = REPO_ROOT / "frontend"
ENV_PATH = REPO_ROOT / ".env"
SUMMARY_FILENAME = "dataset_summary.json"
REPORT_FILENAME = "ab_benchmark_report.json"
AUDIT_DB_FILENAME = "trailguard_audit.db"
TRACES_FILENAME = "decision_traces.json"
SMOKE_PROOF_FILENAME = "live_meko_smoke_proof.json"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
SERVICE_NAME = "trailguard-api"
API_VERSION = "3.0"

MODE_SILOED = "siloed_baseline"
MODE_MEKO = "meko_shared_memory"
MODES = (MODE_SILOED, MODE_MEKO)
MODE_ALIASES = {
    "a": MODE_SILOED,
    "siloed": MODE_SILOED,
    MODE_SILOED: MODE_SILOED,
    "b": MODE_MEKO,
    "meko": MODE_MEKO,
    MODE_MEKO: MODE_MEKO,
}
STANDALONE_RING = "STANDALONE"
RUN_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
RUNNER_HINT = "run: python -m backend.app.benchmark.ab_runner"

STATIC_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
}
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)


class ApiError(Exception):
    def __init__(self, status: HTTPStatus, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def normalize_mode(value: Optional[str]) -> Optional[str]:
    if value is None or value == "":
        return None
    mode = MODE_ALIASES.get(value.strip().lower())
    if mode is None:
        raise ApiError(HTTPStatus.BAD_REQUEST,
                       "unknown mode %r; use one of: a, b, %s" % (value[:40], ", ".join(MODES)))
    return mode


def _read_json(path: Path) -> Optional[Dict[str, Any]]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, "cannot read %s: %s" % (path.name, type(exc).__name__))


class TrailGuardApp:
    """Request-independent API logic (no HTTP), so it can be unit-tested directly."""

    def __init__(self, data_dir: Optional[Path] = None, frontend_dir: Optional[Path] = None,
                 env_path: Optional[Path] = None) -> None:
        self.data_dir = Path(data_dir) if data_dir is not None else DATA_DIR
        self.frontend_dir = Path(frontend_dir) if frontend_dir is not None else FRONTEND_DIR
        self.env_path = Path(env_path) if env_path is not None else ENV_PATH

    # ------------------------------------------------------------------ artifacts
    @property
    def summary_path(self) -> Path:
        return self.data_dir / SUMMARY_FILENAME

    @property
    def report_path(self) -> Path:
        return self.data_dir / REPORT_FILENAME

    @property
    def audit_db_path(self) -> Path:
        return self.data_dir / AUDIT_DB_FILENAME

    @property
    def traces_path(self) -> Path:
        return self.data_dir / TRACES_FILENAME

    @property
    def smoke_proof_path(self) -> Path:
        return self.data_dir / SMOKE_PROOF_FILENAME

    def config(self) -> MekoConfig:
        return MekoConfig.from_env(self.env_path)

    def load_summary(self, required: bool = True) -> Optional[Dict[str, Any]]:
        summary = _read_json(self.summary_path)
        if summary is None and required:
            raise ApiError(HTTPStatus.SERVICE_UNAVAILABLE,
                           "%s missing: run backend/app/benchmark/generator.py" % SUMMARY_FILENAME)
        return summary

    def load_report(self, required: bool = True) -> Optional[Dict[str, Any]]:
        report = _read_json(self.report_path)
        if report is None and required:
            raise ApiError(HTTPStatus.SERVICE_UNAVAILABLE, "%s missing; %s" % (REPORT_FILENAME, RUNNER_HINT))
        if report is not None and not all(m in report.get("modes", {}) for m in MODES):
            raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, "%s does not contain both modes" % REPORT_FILENAME)
        return report

    @staticmethod
    def _report_matches(report: Optional[Mapping[str, Any]], summary: Optional[Mapping[str, Any]]) -> Optional[bool]:
        if report is None or summary is None:
            return None
        return report.get("dataset", {}).get("sha256") == summary.get("dataset_sha256")

    # ------------------------------------------------------------------ /api/health
    def health(self) -> Dict[str, Any]:
        cfg = self.config()
        summary = self.load_summary(required=False)
        report = self.load_report(required=False)
        live_calls = None
        if report is not None:
            live_calls = sum(int(report["modes"][m]["meko_telemetry"].get("live_api_calls", 0)) for m in MODES)
        ready = summary is not None and report is not None and self._report_matches(report, summary) is True
        return {
            "service": SERVICE_NAME,
            "version": API_VERSION,
            "status": "ok" if (ready and cfg.dry_run) else "degraded",
            "dry_run": cfg.dry_run,
            "network_mode": "offline (DRY_RUN, no Meko API calls)" if cfg.dry_run else "live mode configured",
            "artifacts": {
                "dataset_summary": summary is not None,
                "ab_benchmark_report": report is not None,
                "audit_db": self.audit_db_path.is_file(),
                "frontend": (self.frontend_dir / "index.html").is_file(),
            },
            "dataset_sha256": summary.get("dataset_sha256") if summary else None,
            "report_matches_dataset": self._report_matches(report, summary),
            "benchmark_live_api_calls": live_calls,
            "server_live_api_calls": 0,
            "endpoints": [
                "/api/health",
                "/api/benchmark",
                "/api/campaigns",
                "/api/audit/verify",
                "/api/audit/tamper-demo",
                "/api/traces",
                "/api/smoke-proof",
            ],
        }

    # ------------------------------------------------------------------ /api/benchmark
    def benchmark(self, mode: Optional[str] = None) -> Dict[str, Any]:
        mode = normalize_mode(mode)
        report = self.load_report()
        summary = self.load_summary(required=False)
        base = {
            "benchmark": report.get("benchmark"),
            "dataset": report.get("dataset"),
            "dry_run": report.get("dry_run"),
            "report_matches_dataset": self._report_matches(report, summary),
            "modes_available": list(MODES),
        }
        if mode is None:
            base["modes"] = report["modes"]
            base["delta_b_minus_a"] = report.get("delta_b_minus_a", {})
        else:
            other = MODE_MEKO if mode == MODE_SILOED else MODE_SILOED
            base["mode"] = mode
            base["metrics"] = report["modes"][mode]
            base["compared_to"] = other
            base["delta_b_minus_a"] = report.get("delta_b_minus_a", {})
        return base

    # ------------------------------------------------------------------ /api/campaigns
    def campaigns(self, mode: Optional[str] = None) -> Dict[str, Any]:
        mode = normalize_mode(mode)
        summary = self.load_summary()
        report = self.load_report(required=False)
        outcomes: Dict[str, Dict[str, Dict[str, Any]]] = {m: {} for m in MODES}
        patterns: List[Dict[str, Any]] = []
        if report is not None:
            for m in MODES:
                for o in report["modes"][m].get("campaign_outcomes", []):
                    outcomes[m][o["campaign_id"]] = o
            patterns = list(report["modes"][MODE_MEKO].get("promoted_patterns", []))

        campaigns: List[Dict[str, Any]] = []
        for c in summary.get("campaigns", []):
            cid = c["campaign_id"]
            per_mode = {}
            for m in MODES:
                o = outcomes[m].get(cid)
                per_mode[m] = None if o is None else {
                    k: o.get(k) for k in ("first_block_step", "stopped_pre_takeover", "takeover_prevented",
                                          "step_decisions", "is_repeat_ring")
                }
            hits = []
            for p in patterns:
                fields = match_pattern(p, device_id=c.get("device_id"), beneficiary_id=c.get("beneficiary_id"))
                if fields:
                    hits.append({"pattern_id": p["pattern_id"], "fields": fields,
                                 "source_campaign_id": p.get("source_campaign_id")})
            entry = dict(c)
            entry["ring"] = c.get("ring_id") or STANDALONE_RING
            entry["outcomes"] = per_mode
            entry["matched_patterns"] = hits
            if mode is not None:
                entry["outcome"] = per_mode[mode]
            campaigns.append(entry)

        ring_counts: Dict[str, int] = {}
        for c in campaigns:
            ring_counts[c["ring"]] = ring_counts.get(c["ring"], 0) + 1
        return {
            "selected_mode": mode,
            "total": len(campaigns),
            "ring_counts": dict(sorted(ring_counts.items())),
            "dataset_sha256": summary.get("dataset_sha256"),
            "report_available": report is not None,
            "campaigns": campaigns,
            "promoted_patterns": patterns,
            "graph": build_graph(campaigns, patterns),
        }

    # ------------------------------------------------------------------ /api/audit/verify
    def audit_verify(self, run_id: Optional[str] = None) -> Dict[str, Any]:
        if run_id is not None and not RUN_ID_RE.match(run_id):
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid run_id")
        if not self.audit_db_path.is_file():
            raise ApiError(HTTPStatus.SERVICE_UNAVAILABLE, "%s missing; %s" % (AUDIT_DB_FILENAME, RUNNER_HINT))
        report = self.load_report(required=False)
        reported_heads: Dict[str, str] = {}
        if report is not None:
            for m in MODES:
                r = report["modes"][m]
                reported_heads[r.get("run_id", "")] = r.get("final_receipt_sha256", "")
        try:
            store = AuditStore(self.audit_db_path)
        except sqlite3.Error as exc:
            raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, "cannot open audit db: %s" % type(exc).__name__)
        try:
            rows = store.conn.execute(
                "SELECT run_id, mode, started_at, dataset_sha256, metrics_json FROM benchmark_runs ORDER BY run_id"
            ).fetchall()
            if run_id is not None:
                rows = [r for r in rows if r[0] == run_id]
                if not rows:
                    raise ApiError(HTTPStatus.NOT_FOUND, "unknown run_id %s" % run_id)
            runs = []
            for r_id, r_mode, started_at, dataset_sha, metrics_json in rows:
                ok, count, message = store.verify_audit_chain(r_id)
                head, _ = store.chain_head(r_id)
                finalized = None
                if metrics_json:
                    try:
                        finalized = json.loads(metrics_json).get("final_receipt_sha256")
                    except ValueError:
                        finalized = None
                matches_report = None
                if r_id in reported_heads:
                    matches_report = reported_heads[r_id] == head
                runs.append({
                    "run_id": r_id,
                    "mode": r_mode,
                    "started_at": started_at,
                    "dataset_sha256": dataset_sha,
                    "valid": bool(ok),
                    "receipt_count": count,
                    "message": message,
                    "chain_head_sha256": head,
                    "finalized_receipt_sha256": finalized,
                    "matches_report": matches_report,
                })
        finally:
            store.close()
        return {
            "all_valid": bool(runs) and all(r["valid"] and r["matches_report"] is not False for r in runs),
            "runs_checked": len(runs),
            "runs": runs,
        }

    # ------------------------------------------------------------------ /api/audit/tamper-demo
    def audit_tamper_demo(self, run_id: Optional[str] = None) -> Dict[str, Any]:
        """Copy the latest Mode B chain into :memory: SQLite and prove tamper detection."""
        if run_id is not None and not RUN_ID_RE.match(run_id):
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid run_id")
        if not self.audit_db_path.is_file():
            raise ApiError(HTTPStatus.SERVICE_UNAVAILABLE, "%s missing; %s" % (AUDIT_DB_FILENAME, RUNNER_HINT))

        mem_store = AuditStore(":memory:")
        try:
            src_uri = "%s?mode=ro" % self.audit_db_path.resolve().as_uri()
            try:
                src_conn = sqlite3.connect(src_uri, uri=True)
            except sqlite3.Error as exc:
                raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR,
                               "cannot open audit db read-only: %s" % type(exc).__name__)
            try:
                src_conn.backup(mem_store.conn)
            finally:
                src_conn.close()

            if run_id is not None:
                row = mem_store.conn.execute(
                    "SELECT run_id, mode FROM benchmark_runs WHERE run_id = ?", (run_id,)
                ).fetchone()
                if row is None:
                    raise ApiError(HTTPStatus.NOT_FOUND, "unknown run_id %s" % run_id)
            else:
                row = mem_store.conn.execute(
                    "SELECT run_id, mode FROM benchmark_runs WHERE mode = ? "
                    "ORDER BY started_at DESC, run_id DESC LIMIT 1",
                    (MODE_MEKO,),
                ).fetchone()
                if row is None:
                    row = mem_store.conn.execute(
                        "SELECT run_id, mode FROM benchmark_runs ORDER BY started_at DESC, run_id DESC LIMIT 1"
                    ).fetchone()
                if row is None:
                    raise ApiError(HTTPStatus.NOT_FOUND, "no benchmark runs found in audit db")

            target_run_id, target_mode = row[0], row[1]
            before_valid, before_count, before_message = mem_store.verify_audit_chain(target_run_id)
            receipts = mem_store.conn.execute(
                "SELECT seq, run_id, event_id, account_id, campaign_id, channel, action, decision, "
                "risk_score, matched_channels_json, pattern_hits_json, prev_hash, receipt_sha256 "
                "FROM audit_receipts WHERE run_id = ? ORDER BY seq",
                (target_run_id,),
            ).fetchall()
            if not receipts:
                raise ApiError(HTTPStatus.NOT_FOUND, "no receipts found for run_id %s" % target_run_id)

            idx = len(receipts) // 2
            r = receipts[idx]
            (seq, r_run, event_id, account_id, campaign_id, channel, action, orig_decision,
             risk_score, matched_json, hits_json, prev_hash, expected_hash) = r
            tampered_decision = "ALLOW" if orig_decision != "ALLOW" else "BLOCK_AND_FREEZE"
            matched = json.loads(matched_json)
            hits = json.loads(hits_json)
            tampered_payload = _receipt_payload(
                r_run, event_id, account_id, campaign_id, channel, action,
                tampered_decision, risk_score, matched, hits,
            )
            actual_hash = compute_receipt_hash(tampered_payload, prev_hash)

            with mem_store.conn:
                mem_store.conn.execute(
                    "UPDATE audit_receipts SET decision = ? WHERE seq = ?",
                    (tampered_decision, seq),
                )
            after_valid, after_count, after_message = mem_store.verify_audit_chain(target_run_id)
        finally:
            mem_store.close()

        return {
            "run_id": target_run_id,
            "mode": target_mode,
            "in_memory_only": True,
            "disk_db_untouched": True,
            "before_valid": bool(before_valid),
            "before_receipt_count": before_count,
            "before_message": before_message,
            "after_valid": bool(after_valid),
            "after_verified_before_failure": after_count,
            "tampered_receipt_index": idx + 1,
            "tampered_seq": seq,
            "tampered_event_id": event_id,
            "tampered_account_id": account_id,
            "tampered_campaign_id": campaign_id,
            "tampered_field": "decision",
            "original_value": orig_decision,
            "tampered_value": tampered_decision,
            "expected_hash": expected_hash,
            "actual_hash": actual_hash,
            "detection_message": after_message,
        }

    # ------------------------------------------------------------------ /api/traces
    def traces(self) -> Dict[str, Any]:
        payload = _read_json(self.traces_path)
        if payload is None:
            raise ApiError(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "%s missing; run: python tools/build_submission_bundle.py" % TRACES_FILENAME,
            )
        return payload

    # ------------------------------------------------------------------ /api/smoke-proof
    def smoke_proof(self) -> Dict[str, Any]:
        payload = _read_json(self.smoke_proof_path)
        if payload is None:
            return {
                "artifact": "trailguard_live_meko_smoke_proof",
                "available": False,
                "overall_status": "not_run",
                "live_api_calls_used": 0,
                "steps": [],
                "message": "live_meko_smoke_proof.json not found; run tools/live_meko_smoke_test.py --confirm-live",
            }
        # Defensive check: never return a raw token even if the file were altered.
        cfg = self.config()
        key = (cfg.api_key or "").strip()
        raw_text = json.dumps(payload, ensure_ascii=True)
        if "mko_tkn_" in raw_text or (len(key) >= 4 and key in raw_text):
            raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, "smoke proof failed secret redaction check")
        out = dict(payload)
        out.setdefault("available", True)
        return out

    # ------------------------------------------------------------------ static files
    def resolve_static(self, url_path: str) -> Optional[Path]:
        rel = unquote(url_path).lstrip("/") or "index.html"
        if "\x00" in rel or "\\" in rel or ":" in rel:
            return None
        parts = rel.split("/")
        if any(p in ("", ".", "..") or p.startswith(".") for p in parts):
            return None
        root = self.frontend_dir.resolve()
        candidate = (root / Path(*parts)).resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            return None
        if candidate.suffix.lower() not in STATIC_TYPES or not candidate.is_file():
            return None
        return candidate


def build_graph(campaigns: List[Mapping[str, Any]], patterns: List[Mapping[str, Any]]) -> Dict[str, Any]:
    """Entity graph: ring -> campaign -> account / device / beneficiary, pattern -> matched campaigns."""
    nodes: Dict[str, Dict[str, Any]] = {}
    links: List[Dict[str, str]] = []

    def node(node_id: str, kind: str, label: str, **extra: Any) -> str:
        if node_id not in nodes:
            nodes[node_id] = dict({"id": node_id, "type": kind, "label": label}, **extra)
        return node_id

    for c in campaigns:
        ring = node("ring:" + c["ring"], "ring", c["ring"])
        camp = node("campaign:" + c["campaign_id"], "campaign", c["campaign_id"], ring=c["ring"],
                    takeover_amount_usd=c.get("takeover_amount_usd"))
        links.append({"source": ring, "target": camp, "kind": "ring_member"})
        for kind, key, prefix in (("account", "account_id", "account:"), ("device", "device_id", "device:"),
                                  ("beneficiary", "beneficiary_id", "beneficiary:")):
            value = c.get(key)
            if value:
                nid = node(prefix + value, kind, value)
                links.append({"source": camp, "target": nid, "kind": "uses_" + kind})
        for hit in c.get("matched_patterns", []):
            pid = "pattern:" + hit["pattern_id"]
            links.append({"source": pid, "target": camp, "kind": "pattern_match", "mode": MODE_MEKO})
    for p in patterns:
        label = p.get("device_prefix") or p.get("beneficiary_prefix") or p["pattern_id"]
        if p.get("beneficiary_prefix") and p.get("device_prefix"):
            label = "%s + %s" % (p["device_prefix"], p["beneficiary_prefix"])
        node("pattern:" + p["pattern_id"], "pattern", label, mode=MODE_MEKO, asn=p.get("asn"),
             source_campaign_id=p.get("source_campaign_id"), promoted_at=p.get("promoted_at"))
    links = [lk for lk in links if lk["source"] in nodes and lk["target"] in nodes]
    return {"nodes": sorted(nodes.values(), key=lambda n: n["id"]), "links": links}


class TrailGuardHandler(BaseHTTPRequestHandler):
    server_version = "TrailGuard/" + API_VERSION
    sys_version = ""

    @property
    def app(self) -> TrailGuardApp:
        return self.server.app  # type: ignore[attr-defined]

    # ------------------------------------------------------------------ verbs
    def do_GET(self) -> None:
        self._dispatch(head=False)

    def do_HEAD(self) -> None:
        self._dispatch(head=True)

    def _method_not_allowed(self) -> None:
        self._send_json(HTTPStatus.METHOD_NOT_ALLOWED,
                        {"error": "method not allowed", "status": 405}, extra={"Allow": "GET, HEAD"})

    do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _method_not_allowed

    def log_message(self, fmt: str, *args: Any) -> None:
        if not getattr(self.server, "quiet", False):
            sys.stderr.write("[trailguard] %s - %s\n" % (self.address_string(), fmt % args))

    # ------------------------------------------------------------------ routing
    def _routes(self) -> Dict[str, Callable[[Dict[str, List[str]]], Dict[str, Any]]]:
        app = self.app
        return {
            "/api/health": lambda q: app.health(),
            "/api/benchmark": lambda q: app.benchmark(_one(q, "mode")),
            "/api/campaigns": lambda q: app.campaigns(_one(q, "mode")),
            "/api/audit/verify": lambda q: app.audit_verify(_one(q, "run_id")),
            "/api/audit/tamper-demo": lambda q: app.audit_tamper_demo(_one(q, "run_id")),
            "/api/traces": lambda q: app.traces(),
            "/api/smoke-proof": lambda q: app.smoke_proof(),
        }

    def _dispatch(self, head: bool) -> None:
        try:
            parts = urlsplit(self.path)
            path = parts.path.rstrip("/") or "/"
            if path == "/api" or path.startswith("/api/"):
                handler = self._routes().get(path)
                if handler is None:
                    raise ApiError(HTTPStatus.NOT_FOUND, "unknown endpoint %s" % path[:80])
                query = parse_qs(parts.query, keep_blank_values=True, max_num_fields=20)
                self._send_json(HTTPStatus.OK, handler(query), head=head)
                return
            target = self.app.resolve_static(parts.path)
            if target is None:
                raise ApiError(HTTPStatus.NOT_FOUND, "not found")
            body = target.read_bytes()
            self._send(HTTPStatus.OK, body, STATIC_TYPES[target.suffix.lower()], head=head,
                       extra={"Content-Security-Policy": CONTENT_SECURITY_POLICY})
        except ApiError as exc:
            self._send_json(exc.status, {"error": exc.message, "status": int(exc.status)}, head=head)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # pragma: no cover - defensive
            self.log_error("internal error: %s", type(exc).__name__)
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR,
                            {"error": "internal server error", "status": 500}, head=head)

    # ------------------------------------------------------------------ responses
    def _send_json(self, status: HTTPStatus, payload: Mapping[str, Any], head: bool = False,
                   extra: Optional[Dict[str, str]] = None) -> None:
        body = (json.dumps(payload, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", head=head, extra=extra)

    def _send(self, status: HTTPStatus, body: bytes, content_type: str, head: bool = False,
              extra: Optional[Dict[str, str]] = None) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if not head:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


def _one(query: Mapping[str, List[str]], key: str) -> Optional[str]:
    values = query.get(key)
    if not values:
        return None
    if len(values) > 1:
        raise ApiError(HTTPStatus.BAD_REQUEST, "parameter %s given more than once" % key)
    return values[0]


def create_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT, app: Optional[TrailGuardApp] = None,
                  quiet: bool = False) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), TrailGuardHandler)
    server.daemon_threads = True
    server.app = app if app is not None else TrailGuardApp()  # type: ignore[attr-defined]
    server.quiet = quiet  # type: ignore[attr-defined]
    return server


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="TrailGuard Phase 3 API + 3D dashboard server")
    parser.add_argument("--host", default=DEFAULT_HOST, help="bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="TCP port (default: 8765)")
    parser.add_argument("--quiet", action="store_true", help="suppress per-request logging")
    args = parser.parse_args(argv)

    app = TrailGuardApp()
    if not app.config().dry_run:
        print("DRY_RUN is not true in .env; refusing to start (set DRY_RUN=true)", file=sys.stderr)
        return 2
    server = create_server(args.host, args.port, app, quiet=args.quiet)
    host, port = server.server_address[:2]
    print("TrailGuard dashboard: http://%s:%d/  (DRY_RUN=true, offline, Ctrl+C to stop)" % (host, port))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
