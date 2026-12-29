# TrailGuard Forensic Decision Trace Walkthrough

Cryptographically verifiable decision walkthrough generated directly from:
- `data/events_2000.jsonl` (sha256 `bafaa9c02e30ed75974f44aeacc907089c68a77475bc5a51ae1344d0876a144a`)
- `data/ab_benchmark_report.json` (`DRY_RUN=true`, deterministic A/B replay)
- `data/trailguard_audit.db` (SHA-256 chained audit receipts)

## Executive Benchmark Summary

| Metric | Mode A (Siloed Baseline) | Mode B (Meko Shared Memory) | Delta (B - A) |
|---|---:|---:|---:|
| Campaigns stopped pre-takeover | 6 / 18 | 18 / 18 | +12 |
| Takeovers completed (Step 5) | 12 | 0 | -12 |
| USD prevented | $99,121.91 | $311,604.84 | +$212,482.93 |
| USD lost | $212,482.93 | $0.00 | -$212,482.93 |
| Repeat-ring Step-1 interceptions | 0 / 8 | 8 / 8 | +8 |
| Hard-negative false positives | 40 / 60 | 0 / 60 | -40 |
| Audit chain head (SHA-256) | `62bd46525a8a...35e9b13f` | `afeacf507fbb...b88f85da` | verified |

## Case 1: Cross-Channel Discovery & Collective Learning Promotion

**Target:** `ATO-009 | RING_ALPHA_PROXY | ACC-1115`  
**Summary:** First-seen RING_ALPHA_PROXY campaign (ATO-009) evades Mode A across all 5 steps (takeover succeeds at step 5, $23,246.91 lost). Mode B correlates Login -> Device -> Support via ato-raw-signals, blocks at step 3 pre-takeover, freezes ACC-1115, and promotes PAT-D7092767B603, PAT-F624E93C7881 into ato-confirmed-patterns.

### ASCII Sequence Flow

```text
Step 1 (login)   -> LoginAgent (0.60)  -> Meko write raw risk  -> Mode B: STEP_UP_MFA (0.60)
Step 2 (device)  -> DeviceAgent (0.45) -> +1 channel corr (0.65)-> Mode B: STEP_UP_MFA (0.65)
Step 3 (support) -> SupportAgent (0.65)-> +2 channel corr (1.00)-> Mode B: BLOCK_AND_FREEZE
                                       -> Meko promote PAT-D7092767B603 -> ato-confirmed-patterns
Step 4 ($1 test) -> TxAgent (0.35)     -> Pattern hit + Freeze  -> Mode B: BLOCK_AND_FREEZE
Step 5 ($23.2k)  -> TxAgent (0.65)     -> Mode A: ALLOWS WIRE   -> Mode B: BLOCKED ($23,246.91 saved)
```

### Mode A vs Mode B Step-by-Step Delta & SHA-256 Receipts

| Step | Event | Channel / Action | Base | Mode A (Score / Decision) | Mode B (Score / Decision) | Meko Memory Ops | Mode B Receipt SHA-256 (prev -> hash) |
|---:|---|---|---:|---|---|---|---|
| 1 | `EVT-0831` | `login` / `login_success_after_retries` | 0.60 | 0.60 `STEP_UP_MFA` | 0.60 `STEP_UP_MFA` | read raw(0); write risk | `seq 374`: `ff3b42d1c46a...af1a88d3` -> `3d1e660c1cc7...1b79c196` |
| 2 | `EVT-0837` | `device` / `device_posture_change` | 0.45 | 0.45 `STEP_UP_MFA` | 0.65 `STEP_UP_MFA` | read raw(1); write risk | `seq 375`: `3d1e660c1cc7...1b79c196` -> `c014773d1cf9...d77c61ec` |
| 3 | `EVT-0839` | `support` / `mfa_reset_and_phone_update` | 0.65 | 0.65 `STEP_UP_MFA` | 1.00 `BLOCK_AND_FREEZE` | read raw(2); write risk; promote PAT-D7092767B603 | `seq 376`: `c014773d1cf9...d77c61ec` -> `806b6178d282...0cd58808` |
| 4 | `EVT-0851` | `transaction` / `micro_test_transfer` | 0.35 | 0.35 `ALLOW` | 1.00 `BLOCK_AND_FREEZE` | read raw(3); hit PAT-D7092767B603; write risk; promote PAT-F624E93C7881 | `seq 377`: `806b6178d282...0cd58808` -> `b88dbe8a950f...ea70fbd8` |
| 5 | `EVT-0865` | `transaction` / `high_value_wire_out` | 0.65 | 0.65 `STEP_UP_MFA` | 1.00 `BLOCK_AND_FREEZE` | read raw(4); hit PAT-D7092767B603,PAT-F624E93C7881; write risk; promote PAT-F624E93C7881 | `seq 378`: `b88dbe8a950f...ea70fbd8` -> `7f21ae75d630...e6bee817` |

Full Mode B SHA-256 receipts for Case 1:
- Step 1 (`EVT-0831`): `seq=374`, `prev_hash=ff3b42d1c46a0529003663396879f7f3f3264b7e48dc870399191de5af1a88d3`, `receipt_sha256=3d1e660c1cc778a5cd2fdc1f632c3f4e55ea278a15a573a013b6c4e11b79c196`
- Step 2 (`EVT-0837`): `seq=375`, `prev_hash=3d1e660c1cc778a5cd2fdc1f632c3f4e55ea278a15a573a013b6c4e11b79c196`, `receipt_sha256=c014773d1cf9d45adc367589dc14bfe88ab71151f00e55de3dd472bad77c61ec`
- Step 3 (`EVT-0839`): `seq=376`, `prev_hash=c014773d1cf9d45adc367589dc14bfe88ab71151f00e55de3dd472bad77c61ec`, `receipt_sha256=806b6178d2829fe32a795608af786ee5d707fa79fa10c339ba5273e00cd58808`
- Step 4 (`EVT-0851`): `seq=377`, `prev_hash=806b6178d2829fe32a795608af786ee5d707fa79fa10c339ba5273e00cd58808`, `receipt_sha256=b88dbe8a950fcaf3763c7cfe0ed986d5fe2e9f269df89227a7c67674ea70fbd8`
- Step 5 (`EVT-0865`): `seq=378`, `prev_hash=b88dbe8a950fcaf3763c7cfe0ed986d5fe2e9f269df89227a7c67674ea70fbd8`, `receipt_sha256=7f21ae75d630a2a803fc5402e5f7e36b557fe64916d8d9985533292ce6bee817`

## Case 2: Repeat-Ring Instant Step-1 Interception

**Target:** `ATO-011 | RING_BETA_SIMSWAP | ACC-1079`  
**Summary:** Repeat-ring campaign ATO-011 shares ASN AS9009 and device family fp_simswap_44 with prior campaign ATO-001. Mode A requires 2 steps before blocking, whereas Mode B matches ato-confirmed-patterns (PAT-6E7B959809D5, PAT-13786CDFEC34) on Step 1 Login and freezes ACC-1079 immediately, protecting $14,296.47 pre-takeover.

### ASCII Sequence Flow

```text
Prior Campaign ATO-001 -> promoted PAT-6E7B959809D5 + PAT-13786CDFEC34 (fp_simswap_44 @ AS9009)
Step 1 (login, ATO-011) -> LoginAgent (0.60) + Meko pattern hit (+0.40) -> Mode B: BLOCK_AND_FREEZE (1.00)
                        -> Account ACC-1079 frozen at Step 1 (Mode A took until Step 2)
Steps 2-5               -> Frozen + confirmed pattern match -> $14,296.47 wire prevented pre-takeover
```

### Mode A vs Mode B Step-by-Step Delta & SHA-256 Receipts

| Step | Event | Channel / Action | Base | Mode A (Score / Decision) | Mode B (Score / Decision) | Meko Memory Ops | Mode B Receipt SHA-256 (prev -> hash) |
|---:|---|---|---:|---|---|---|---|
| 1 | `EVT-1056` | `login` / `login_success_after_retries` | 0.60 | 0.60 `STEP_UP_MFA` | 1.00 `BLOCK_AND_FREEZE` | read raw(0); hit PAT-13786CDFEC34,PAT-6E7B959809D5; write risk | `seq 384`: `ae39b7596828...554a72ac` -> `265dd36891df...8216799d` |
| 2 | `EVT-1063` | `device` / `device_posture_change` | 0.75 | 0.75 `BLOCK_AND_FREEZE` | 1.00 `BLOCK_AND_FREEZE` | read raw(1); hit PAT-13786CDFEC34,PAT-6E7B959809D5; write risk; promote PAT-6E7B959809D5 | `seq 386`: `5120bde76887...bf0cfcf7` -> `ad3ffd363ac1...549b288f` |
| 3 | `EVT-1065` | `support` / `mfa_reset_and_phone_update` | 0.65 | 0.65 `STEP_UP_MFA` | 1.00 `BLOCK_AND_FREEZE` | read raw(2); hit PAT-13786CDFEC34,PAT-6E7B959809D5; write risk; promote PAT-6E7B959809D5 | `seq 387`: `ad3ffd363ac1...549b288f` -> `a44712d03742...8574f5c4` |
| 4 | `EVT-1075` | `transaction` / `micro_test_transfer` | 0.35 | 0.35 `BLOCK_AND_FREEZE` | 1.00 `BLOCK_AND_FREEZE` | read raw(3); hit PAT-13786CDFEC34,PAT-6E7B959809D5; write risk; promote PAT-13786CDFEC34 | `seq 388`: `a44712d03742...8574f5c4` -> `64d3ab2e63ed...ba6b9951` |
| 5 | `EVT-1080` | `transaction` / `high_value_wire_out` | 0.65 | 0.65 `BLOCK_AND_FREEZE` | 1.00 `BLOCK_AND_FREEZE` | read raw(4); hit PAT-13786CDFEC34,PAT-6E7B959809D5; write risk; promote PAT-13786CDFEC34 | `seq 389`: `64d3ab2e63ed...ba6b9951` -> `cb37cf56a2d7...30ef5f78` |

Full Mode B SHA-256 receipts for Case 2:
- Step 1 (`EVT-1056`): `seq=384`, `prev_hash=ae39b759682868af509268b1fc061e4523e480a62113280c4f7b5b18554a72ac`, `receipt_sha256=265dd36891dfe0b9dafb67b71964647ed40f99f1d7639a89d65cb72c8216799d`
- Step 2 (`EVT-1063`): `seq=386`, `prev_hash=5120bde76887ad20cd64b9a93e30127331dcfed79e863b3bdb9a2f02bf0cfcf7`, `receipt_sha256=ad3ffd363ac16dccfbfc9dfc94cf82b1553145911c309ffa77a23ff1549b288f`
- Step 3 (`EVT-1065`): `seq=387`, `prev_hash=ad3ffd363ac16dccfbfc9dfc94cf82b1553145911c309ffa77a23ff1549b288f`, `receipt_sha256=a44712d03742a7de6a3da7096313ccfd760fdcbc7139d8b224da14f88574f5c4`
- Step 4 (`EVT-1075`): `seq=388`, `prev_hash=a44712d03742a7de6a3da7096313ccfd760fdcbc7139d8b224da14f88574f5c4`, `receipt_sha256=64d3ab2e63ede8ac96b8d0f5f68fac0e32b35e79622837155434f098ba6b9951`
- Step 5 (`EVT-1080`): `seq=389`, `prev_hash=64d3ab2e63ede8ac96b8d0f5f68fac0e32b35e79622837155434f098ba6b9951`, `receipt_sha256=cb37cf56a2d729c572a7697c8fc40cea11a11e4892a1ea0407fc246430ef5f78`

## Case 3: Adversarial Hard-Negative Precision Proof

**Target:** `EVT-0147 | Benign Travel Login | ACC-1057 (0/60 False Positives)`  
**Summary:** Legitimate Singapore travel login (EVT-0147 on ACC-1057, trusted device dev_trusted_8428, travel notice on file). Mode A has no memory context and falsely flags STEP_UP_MFA (0.45, receipt seq 221). Mode B verifies clean 120-min ato-raw-signals history and 0 ato-confirmed-patterns hits, applying TRUST_DISCOUNT (0.09) -> ALLOW (0/60 hard-negative false positives vs 40/60 in Mode A).

### ASCII Sequence Flow

```text
Event EVT-0147 (ACC-1057, Singapore travel login, dev_trusted_8428, travel_notice_on_file=true)
LoginAgent base_score = 0.45 (out-of-region login)
Mode A (siloed): no memory -> STEP_UP_MFA (0.45) -> FALSE POSITIVE (seq 221)
Mode B (Meko):   read ato-raw-signals (0 prior risks) + ato-confirmed-patterns (0 hits)
                 trust_verified=true -> 0.45 * 0.20 = 0.09 -> ALLOW (0/60 hard-negative FPs)
```

### Mode A vs Mode B Step-by-Step Delta & SHA-256 Receipts

| Step | Event | Channel / Action | Base | Mode A (Score / Decision) | Mode B (Score / Decision) | Meko Memory Ops | Mode B Receipt SHA-256 (prev -> hash) |
|---:|---|---|---:|---|---|---|---|
| 1 | `EVT-0147` | `login` / `legit_travel_login` | 0.45 | 0.45 `STEP_UP_MFA` | 0.09 `ALLOW` | read raw(0); write trust | ALLOW (no risk receipt; Mode A `seq 221`: `9ae0deacbdad...824f885b`) |

Full Mode B SHA-256 receipts for Case 3:
- Step 1 (`EVT-0147`): Mode B `ALLOW` (trust verified); Mode A false-positive receipt `seq=221`, `prev_hash=25fcff7284dafe5724a7a7c46e04a7b1f1b84370dd60c6d5b82b5a2a00ae9117`, `receipt_sha256=9ae0deacbdadc780c060640e1255ca1823d36a5eb38f7feb0426145c824f885b`
