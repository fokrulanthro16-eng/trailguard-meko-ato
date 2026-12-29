# TrailGuard - Cross-Channel ATO Defense with Meko Shared Memory

**Demo Video (2m 49s, 1080p):** https://youtu.be/9FYyeTq_Ua0  
**Repository:** https://github.com/fokrulanthro16-eng/trailguard-meko-ato  
**Live Demo:** Zero-backend `frontend/static_data/` Vercel preview (via `vercel.json`)

TrailGuard stops multi-step account takeover (ATO) campaigns before the final wire
transfer by connecting four channel agents (`LoginAgent`, `DeviceAgent`, `SupportAgent`,
`TransactionAgent`) and one policy `Orchestrator` through two Meko Shared Memory
datapacks: `ato-raw-signals` and `ato-confirmed-patterns`. Everything runs
deterministically on the Python 3.12 standard library (**Zero external dependencies**).

## Executive KPI Highlights

| Metric | Mode A (Siloed Baseline) | Mode B (Meko Shared Memory) | Impact (B - A) |
|---|---:|---:|---:|
| Campaigns stopped pre-takeover | 6 / 18 | 18 / 18 | +12 (100% stopped) |
| Takeovers completed (Step 5 wire) | 12 | 0 | -12 (0 losses) |
| Fraud USD prevented | $99,121.91 | $311,604.84 | +$212,482.93 |
| Fraud USD lost | $212,482.93 | $0.00 | -$212,482.93 |
| Repeat-ring Step-1 interceptions | 0 / 8 | 8 / 8 | +8 (mean step 1.00) |
| Hard-negative false positives | 40 / 60 | 0 / 60 | -40 (100% precision) |
| Promoted Collective Learning patterns | 0 | 20 | +20 signatures |
| SHA-256 audit chain integrity | 119 receipts verified | 94 receipts verified | Tamper-evident |

## Architecture

```text
                    data/events_2000.jsonl (2,000 events, seed 42, sha256-verified)
                                               |
                                               v
  +----------------------- 4 + 1 Multi-Agent Engine (Python 3.12 stdlib) ----------------------+
  |  LoginAgent       DeviceAgent       SupportAgent       TransactionAgent   (4 specialists)  |
  |      \                 |                 |                  /                              |
  |       +----------------+--------+--------+-----------------+                               |
  |                                 v                                                          |
  |                   +1 Orchestrator / Policy Gatekeeper                                      |
  |         ALLOW (<0.45)  |  STEP_UP_MFA (0.45-0.74)  |  BLOCK_AND_FREEZE (>=0.75)            |
  +-----------------+------------------------------------------------+-------------------------+
                    | 120-min window + pattern read/promote          | SHA-256 chained receipts
                    v                                                v
  +----------- Meko Shared Memory -----------+       +----- SQLite Audit Store ----------------+
  | ato-raw-signals        120m raw + trust  |       | data/trailguard_audit.db                |
  | ato-confirmed-patterns ring signatures   |       | H_n = SHA-256(payload_n || H_(n-1))     |
  | DRY_RUN=true: LocalMekoStore (offline)   |       | /api/audit/tamper-demo (:memory: proof) |
  | Live: REST/MCP + QuotaGuardError breaker |       +-----------------------------------------+
  +------------------------------------------+
                    |
                    v
  backend/app/server.py (127.0.0.1:8765)  -->  frontend/index.html (3D Three.js + Traces)
  /api/health, /api/benchmark, /api/campaigns, /api/traces, /api/smoke-proof,
  /api/audit/verify, /api/audit/tamper-demo   (plus ./static_data/ fallback for Vercel)
```

## Visual Showcase

### 1. Mode A (Siloed Baseline) - 12 Takeovers Completed, $212,482.93 Lost
![Mode A Siloed Baseline](docs/screenshots/01_mode_a_siloed.png)

### 2. Mode B (Meko Shared Memory) - 18/18 Stopped Pre-Takeover, $0.00 Lost, 0/60 FP
![Mode B Meko Shared Memory](docs/screenshots/02_mode_b_meko.png)

### 3. Forensic Decision Trace Spotlight (ATO-009 Cross-Channel Discovery)
![Decision Trace Spotlight](docs/screenshots/03_trace_spotlight.png)

### 4. Non-Destructive In-Memory SHA-256 Tamper Detection (EVT-0953, seq 380)
![Tamper Detection Alert](docs/screenshots/04_tamper_detection.png)

### 5. Redacted Live Meko Smoke Proof (8/10 Calls, 3/3 Memory-Add Writes OK)
![Live Meko Smoke Proof](docs/screenshots/05_ab_benchmark_proof.png)

## Forensic Walkthrough & Pitch Kit

* [TRACE_WALKTHROUGH.md](TRACE_WALKTHROUGH.md) - Forensic step-by-step analysis of Case 1
  (`ATO-009` cross-channel discovery & promotion), Case 2 (`ATO-011` repeat-ring Step-1
  interception), and Case 3 (`EVT-0147` 0/60 hard-negative precision) with full SHA-256 receipts.
* [docs/pitch_deck.html](docs/pitch_deck.html) - 10-slide interactive dark-mode presentation
  with inline SVG diagrams and `@media print` 16:9 PDF export.
* [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) - 3m 45s timed walkthrough script & judge Q&A.
* [scripts/record_demo.py](scripts/record_demo.py) - Playwright + `edge-tts` + FFmpeg 1080p/4K recorder.

## Reproducible A/B Benchmark

Same 2,000 events, same specialist agents, fresh state per mode. Values match
`data/ab_benchmark_report.json` (dataset sha256
`bafaa9c02e30ed75974f44aeacc907089c68a77475bc5a51ae1344d0876a144a`, `DRY_RUN=true`).

| Metric | Mode A: siloed baseline | Mode B: Meko shared memory | Delta (B-A) |
|---|---:|---:|---:|
| `total_campaigns` | 18 | 18 | |
| `campaigns_stopped_pre_takeover` | 6 | 18 | +12 |
| `takeovers_completed_step5` | 12 | 0 | -12 |
| `usd_at_risk_total` | 311,604.84 | 311,604.84 | |
| `usd_prevented` | 99,121.91 | 311,604.84 | +212,482.93 |
| `usd_lost` | 212,482.93 | 0.00 | -212,482.93 |
| `mean_detection_step_all` | 2.00 | 1.83 | -0.17 |
| `mean_detection_step_repeat_rings` | 2.00 | 1.00 | -1.00 |
| `step1_ring_interceptions` (of 8 repeat-ring campaigns) | 0 | 8 | +8 |
| `false_positives_total` | 40 | 0 | -40 |
| `false_positives_hard_negatives` (of 60) | 40 | 0 | -40 |
| `benign_block_rate_pct` | 0.00 | 0.00 | 0.00 |
| `pattern_promotions` | 0 | 20 | |
| `live_api_calls` | 0 | 0 | |
| `audit_receipt_count` | 119 | 94 | |
| `audit_chain_valid` | yes | yes | |

Final audit receipts (deterministic across runs):
* Mode A `final_receipt_sha256`: `62bd46525a8a2dd97df762dd8809427d7fdb4996ebd8234d03b3b95d35e9b13f`
* Mode B `final_receipt_sha256`: `afeacf507fbb5f2054daee277bddedf34617487ff94ea5fa1523fae0b88f85da`

## Live Meko Smoke Proof (Hard-Capped Single Shot)

Executed once against live Meko (`https://mcp.mekodata.ai/mcp`) via
`tools/live_meko_smoke_test.py --confirm-live --max-calls 10 --index-wait-seconds 15`
and recorded in `data/live_meko_smoke_proof.json` (zero secrets, `.env` untouched):

* **Calls used:** `8 / 10` (MCP initialize + 3 `memory_add` + 4 `memory_search` with 15s indexing wait + 1 extra poll)
* **Datapacks:** `ato-raw-signals` (`f4e2c450-84c1-49aa-a636-5a0f814c2b4a`),
  `ato-confirmed-patterns` (`ee2204cb-ff29-4327-afd0-e10a91e5d405`)
* **Step results:** `write_raw_signal_login` (`ok`), `write_raw_signal_device` (`ok`),
  `promote_confirmed_pattern` (`ok`), while `query_raw_signals` and `query_confirmed_patterns`
  returned `not_found` (0 rows after 15s wait + 7.5s extra poll; `overall_status: "fail"`
  preserved under 1-shot quota lock with no retry loop).
* **Proof SHA-256:** `37ef9c8a86f32a874c778abf79184c1f62d1940f17e87981b2273b1550b95151`

## Quickstart (1-Command Local Launch)

```powershell
# 1. Start the offline API + 3D dashboard -> http://127.0.0.1:8765/
python -m backend.app.server --port 8765
```

Full reproducible pipeline from scratch (Python 3.12 stdlib only, no `pip install`):

```powershell
Copy-Item .env.example .env
python backend/app/benchmark/generator.py
python -m backend.app.benchmark.ab_runner
python tools/build_submission_bundle.py
python -m backend.app.server --port 8765
python -m unittest discover -s tests -v
# Opt-in live Meko verification (hard-capped at 8 calls):
python tools/live_meko_smoke_test.py --confirm-live --max-calls 8
```

Dashboard shortcuts: `A` / `B` switch modes, `L` toggles node labels, `1` / `2` / `3`
spotlight forensic cases in 3D, `R` resets camera.

## Vercel Static Deployment

`tools/build_submission_bundle.py` exports redacted JSON snapshots into
`frontend/static_data/` and `vercel.json` serves `frontend/` directly. When deployed
statically, `frontend/index.html` automatically falls back from `/api/...` to
`./static_data/...json` and displays the **Static Judge Preview** badge:

```powershell
vercel --prod
```

## Security & Quota Guardrails

* `DRY_RUN=true` by default across benchmark, server, and test suite; `.env` is git-ignored.
* `QuotaGuardError` circuit breaker enforces `max_live_calls` before any HTTP call.
* Non-destructive tamper demo (`/api/audit/tamper-demo`) uses SQLite `?mode=ro` backup into `:memory:`.
* Automated Phase 5 test suite enforces zero secret leaks across all generated files.


**Live Demo:** https://trailguard-meko-ato.vercel.app/
