# TrailGuard - HackerEarth Hackathon Submission Pack

Ready-to-copy submission fields for HackerEarth.

---

## Project Title

TrailGuard: Cross-Channel ATO Fraud Defense with Meko Shared Memory

## Short Tagline

Stopping multi-step account takeovers pre-wire with 4 channel agents, Meko Shared Memory, and a SHA-256 tamper-evident audit chain (18/18 stopped, $311,604.84 saved, $0.00 lost, 0/60 false positives).

## Demo Video URL

https://youtu.be/9FYyeTq_Ua0

## Repository URL

https://github.com/fokrulanthro16-eng/trailguard-meko-ato

## Live Demo URL

- **Zero-Backend Vercel Import (1-Click from Public GitHub Repo):**  
  `https://vercel.com/new/import?s=https://github.com/fokrulanthro16-eng/trailguard-meko-ato`  
  *(Global `vercel` CLI was not installed in the release environment, so `vercel.json` + `frontend/static_data/*.json` are verified and ready for 1-click Vercel production import or `npm i -g vercel && vercel --prod --yes`.)*
- **Local Live Server (1-Command):** `python -m backend.app.server --port 8765` -> `http://127.0.0.1:8765/`

---

## Full Project Description

### The Problem
Account takeover (ATO) is rarely a single isolated event - attackers split takeovers into subtle multi-step campaigns across **Login -> Device -> Support -> Micro-test -> High-value Wire**. Siloed fraud engines score each channel in isolation, missing cross-channel intent until the final wire drains funds while also falsely flagging legitimate customers (such as travelers or known-device wires).

### The TrailGuard + Meko Shared Memory Architecture
TrailGuard replaces siloed scoring with a deterministic **4 + 1 Multi-Agent Engine** wired to two **Meko Shared Memory** datapacks:
- **4 Specialist Channel Agents:** `LoginAgent`, `DeviceAgent`, `SupportAgent`, and `TransactionAgent` compute per-event base risk and extract entity keys (`account_id`, `device_id`, `asn`, `beneficiary_id`) plus claimed benign trust signals.
- **+1 Policy Orchestrator:** Queries Meko's 120-minute cross-channel memory window (`ato-raw-signals`) and Collective Learning signatures (`ato-confirmed-patterns`) to issue `ALLOW`, `STEP_UP_MFA`, or `BLOCK_AND_FREEZE`.
- **Collective Learning:** Multi-channel blocks promote reusable threat patterns (ASN + device family + beneficiary prefix) into `ato-confirmed-patterns` so repeat fraud rings are intercepted on Step 1.
- **Tamper-Evident Audit Ledger:** Every `STEP_UP_MFA` and `BLOCK_AND_FREEZE` decision is sealed into a SHA-256 hash-chained SQLite store (`data/trailguard_audit.db`), with a live non-destructive in-memory tamper-detection proof (`GET /api/audit/tamper-demo`).

### Controlled A/B Benchmark Results (`2,000` Events, Seed `42`, `DRY_RUN=true`)
Running the exact same 4 specialist agents on the exact same 2,000 events (`dataset_sha256: bafaa9c02e30ed75974f44aeacc907089c68a77475bc5a51ae1344d0876a144a`):

| Metric | Mode A: Siloed Baseline | Mode B: Meko Shared Memory | Delta (B - A) |
|---|---:|---:|---:|
| Campaigns stopped pre-takeover | 6 / 18 | **18 / 18** | **+12** |
| Takeovers completed (Step 5 wire) | 12 | **0** | **-12** |
| Fraud USD prevented | $99,121.91 | **$311,604.84** | **+$212,482.93** |
| Fraud USD lost | $212,482.93 | **$0.00** | **-$212,482.93** |
| Repeat-ring Step-1 interceptions | 0 / 8 | **8 / 8** | **+8** |
| Hard-negative false positives (/60) | 40 / 60 | **0 / 60** | **-40** |
| Collective Learning promoted patterns | 0 | **20** | **+20** |
| SHA-256 audit receipts verified | 119 | **94** | Verified |

### Three Forensic Decision Traces (`TRACE_WALKTHROUGH.md`)
1. **Case 1 (`ATO-009` | `RING_ALPHA_PROXY` | `ACC-1115`):** Mode A allows all 5 steps and loses `$23,246.91`. Mode B correlates Login -> Device -> Support in `ato-raw-signals`, blocks at Step 3 pre-takeover (`seq 376`), freezes `ACC-1115`, and promotes `PAT-D7092767B603` + `PAT-F624E93C7881` to `ato-confirmed-patterns`.
2. **Case 2 (`ATO-011` | `RING_BETA_SIMSWAP` | `ACC-1079`):** Using signatures promoted from earlier campaign `ATO-001`, Mode B intercepts `ATO-011` immediately on Step 1 Login (`seq 384`, protecting `$14,296.47`).
3. **Case 3 (`EVT-0147` | `ACC-1057` | Hard-Negative Precision):** Legitimate Singapore travel login on `dev_trusted_8428` with travel notice on file. Mode A falsely flags `STEP_UP_MFA` (`seq 221`); Mode B verifies clean 120-min memory and 0 pattern hits, applying `TRUST_DISCOUNT` -> `ALLOW` (`0/60` hard-negative FPs).

### Live Meko Smoke Proof & Engineering Discipline
- **Zero External Runtime Dependencies:** `backend/`, `tools/`, and `tests/` use Python 3.12 stdlib only; **55 / 55** automated unit and secret-leak tests pass.
- **Hard-Capped Live Meko Smoke Proof (`data/live_meko_smoke_proof.json`):** Executed once under `--max-calls 10` (`8 / 10` calls used, `run_id: 0cac7f61`, `proof_sha256: 37ef9c8a86f32a874c778abf79184c1f62d1940f17e87981b2273b1550b95151`, zero secrets): all 3 `memory_add` writes (`write_raw_signal_login`, `write_raw_signal_device`, `promote_confirmed_pattern`) succeeded (`ok`) into `ato-raw-signals` and `ato-confirmed-patterns`, while immediate `memory_search` queries returned `0` rows (`not_found`) during Meko's async indexing window (`overall_status: "fail"` preserved honestly under our single-shot quota lock).

---

## Gallery Screenshots & Attachments Checklist

Upload these verified local assets directly to HackerEarth:
- **Thumbnail / Cover Image:** `docs/trailguard_demo_thumbnail.png` (`1280x720`)
- **Gallery Screenshot 1 (Mode A Siloed Baseline):** `docs/screenshots/01_mode_a_siloed.png` (`1920x1080`)
- **Gallery Screenshot 2 (Mode B Meko Shared Memory):** `docs/screenshots/02_mode_b_meko.png` (`1920x1080`)
- **Gallery Screenshot 3 (3D Decision Trace Spotlight - ATO-009):** `docs/screenshots/03_trace_spotlight.png` (`1920x1080`)
- **Gallery Screenshot 4 (In-Memory SHA-256 Tamper Detection):** `docs/screenshots/04_tamper_detection.png` (`1920x1080`)
- **Gallery Screenshot 5 (Redacted Live Meko Smoke Proof):** `docs/screenshots/05_ab_benchmark_proof.png` (`1920x1080`)
- **Pitch Deck PDF Attachment:** `docs/pitch_deck.pdf` (10 slides, 16:9)
- **Local Final Master Video (if needed alongside YouTube):** `docs/trailguard_demo_final_1080p.mp4` (2m 49s, 1080p30)


**Live Demo:** https://trailguard-meko-ato.vercel.app/
