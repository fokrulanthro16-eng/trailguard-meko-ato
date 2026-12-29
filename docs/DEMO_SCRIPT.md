# TrailGuard Broadcast Demo Narration Script (2m 49s)

Final master runtime: **2 minutes 48.8 seconds** (`168.80s`, `1920x1080 @ 30fps`).  
Live master: `docs/trailguard_demo_final_1080p.mp4` | Subtitles: `docs/trailguard_demo_final_1080p.srt` | Chapters: `docs/youtube_chapters.txt`.

---

## Timeline & Spoken Script

### [00:00 - 00:33] Intro - Fokrul Islam (Founder Voiceover)
- **Visuals:** `00:00-00:02.2` Title Card (`TrailGuard | FOKRUL ISLAM | FOUNDER`), crossfading into live **Mode A (Siloed baseline)** dashboard (`Labels: Hover only`) with live audio-reactive waveform. Highlights `$212,482.93 LOST | 12 TAKEOVERS`, then flips **`B`** into Mode B (`18/18 STOPPED | $0 LOST | 0 FP`).
- **Spoken:**  
  "Hi, I'm Fokrul Islam, Lead AI Systems and Infrastructure Architect, and this is TrailGuard. A zero-dependency cross-channel ATO defense engine built with Meko shared memory. On 2,000 cross-channel events, siloed detection loses over $212,000. Give those exact same agents shared memory in Meko, and TrailGuard stops 18 of 18 campaigns pre-takeover with $0 lost and 0 false positives."

### [00:33 - 01:00] Chapter 01 - Shared Memory Shift (`en-US-ChristopherNeural`)
- **Visuals:** Mode B 3D graph orbit + hover tooltip on ring hub + smooth scroll over Mode B metrics & `20` promoted patterns.
- **Spoken:**  
  "Same 2,000 events, zero cloud LLM guesswork. TrailGuard links four channel agents through two Meko datapacks: raw signals for cross-channel correlation, and confirmed patterns for collective defense. Takeovers drop from twelve to zero, preventing $311,604.84, building 20 learned patterns, and cutting false positives from 40 to zero."

### [01:00 - 01:20] Chapter 02 - Forensic Trace: ATO-009 (`1`)
- **Visuals:** Keypress `1` flies 3D camera onto `ATO-009` (`RING_ALPHA_PROXY`); scrolls to inspect 5-step cross-channel timeline and `$23,246.91` prevented.
- **Spoken:**  
  "Press 1 for Case 1: ATO-009. Subtle login, device, and support signals look harmless alone, but Meko links them in raw signals, stops the attack pre-takeover saving $23,246.91, and promotes the ring signature to confirmed patterns."

### [01:20 - 01:42] Chapter 03 - Forensic Trace: ATO-011 (`2`)
- **Visuals:** Keypress `2` spotlights `ATO-011 | RING_BETA_SIMSWAP`, highlighting Step-1 interception and `$14,296.47` protected.
- **Spoken:**  
  "Press 2 for Case 2: ATO-011, part of Ring Beta SIM-Swap. Using that shared pattern, TrailGuard blocks the repeat ring at Step 1, saving $14,296.47. Across the benchmark, Mode B delivers eight Step-1 repeat-ring interceptions."

### [01:42 - 02:01] Chapter 04 - Forensic Trace: EVT-0147 (`3` -> `R`)
- **Visuals:** Keypress `3` spotlights `EVT-0147` (`ACC-1057`), showing Mode A false positive vs Mode B `ALLOW` (`0/60`), then `R` resets 3D camera.
- **Spoken:**  
  "Press 3 for Case 3: event EVT-0147, one of 60 hard-negative benign cases. Mode A falsely flags it. Mode B checks cross-channel trust context in Meko and allows it cleanly, zero false positives out of 60."

### [02:01 - 02:21] Chapter 05 - Tamper-Evident Audit & In-Memory Demo
- **Visuals:** Virtual cursor glides and clicks `Re-verify audit chains` (`94` valid receipts), then clicks `Simulate Tamper Attack`, revealing red-alert cryptographic mismatch on `EVT-0953` (`seq 380`).
- **Spoken:**  
  "Every decision joins a SHA-256 SQLite audit chain, 94 verified receipts in Mode B. Clicking Simulate Tamper Attack copies the ledger in memory, leaves disk untouched, mutates event EVT-0953 at sequence 380, and instantly catches the hash mismatch."

### [02:21 - 02:49] Chapter 06 - Live Proof, Architecture & End-Card
- **Visuals:** Clicks `Live Meko` status pill (`8/10` calls, `3/3` writes OK, `async indexing` honest result), closes modal, scrolls to A/B Comparison table, and crossfades into the 3.5s closing KPI end-card (`02:45 - 02:49`).
- **Spoken:**  
  "Built with pure Python 3.12 stdlib, zero runtime dependencies, DRY_RUN quota guards, and 55 passing tests. Our 8-of-10-call live smoke test confirmed all three Meko writes succeeded, though immediate search returned zero rows during async indexing. Shared memory turns isolated alerts into collective immunity."

---

## Judge Q&A Cheat Sheet

1. **Why did the benchmark run with `DRY_RUN=true` instead of calling live Meko 2,000 times?**  
   To guarantee deterministic, sub-second, zero-cost reproducibility during judging while respecting API quota. `LocalMekoStore` implements the exact same datapack semantics as live Meko, and `tools/live_meko_smoke_test.py --confirm-live --max-calls 10 --index-wait-seconds 15` proves real live MCP connectivity (`data/live_meko_smoke_proof.json`, `run_id: 0cac7f61`).
2. **Why did `query_raw_signals` and `query_confirmed_patterns` report `not_found` in the live smoke proof?**  
   Even after 15.0s + 7.5s indexing waits (`8/10` calls used), `memory_search` returned 0 rows during Meko's async indexing window. All 3 `memory_add` writes succeeded with HTTP 200 into `ato-raw-signals` and `ato-confirmed-patterns`, and we honored our single-shot quota lock without looping.
3. **Does `Simulate Tamper Attack` modify `data/trailguard_audit.db`?**  
   No. `/api/audit/tamper-demo` opens `data/trailguard_audit.db` with `?mode=ro`, backs it up into SQLite `:memory:`, and mutates only the in-memory copy. Automated tests assert the disk DB SHA-256 is byte-for-byte identical before and after.
4. **How do you prevent false positives if an attacker mimics a benign travel notice?**  
   Trust discounts only apply when `ato-raw-signals` has zero prior risk signals in the 120-minute window AND `ato-confirmed-patterns` has zero matches AND the device carries a `dev_trusted_` identity.
5. **What external dependencies does TrailGuard require at runtime?**  
   Zero. `backend/`, `tools/`, and `tests/` use only the Python 3.12 standard library, and `frontend/index.html` falls back to a native HTML5 2D projection if the Three.js CDN is unreachable.
