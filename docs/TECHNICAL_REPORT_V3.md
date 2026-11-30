# LokalSOC-DE v3 Technical Report: Open-Weight Multi-Sensor German SOC Alert Triage

**Version:** `v0.3-multisensor-release`  
**Base Model:** `Qwen/Qwen3-4B-Instruct-2507` (`4.02B` parameters, `Apache-2.0`)  
**Artifacts:** MLX 4-bit + Rank-32 LoRA Adapter (`112.0 MB`), BF16 Fused Safetensors (`8.05 GB`), Standalone `Q8_0` GGUF (`4.28 GB`) + Ollama `lokalsoc-de:4b-v3`  
**License:** `Apache-2.0` (code & weights); training corpora strictly restricted to `CC-BY-4.0` and `Apache-2.0`

---

## 1. Executive Summary

German small and mid-sized enterprises (*Mittelstand*), municipal IT departments (*Kommunalverwaltungen*), and regional MSSPs face heightened incident-detection and reporting obligations under Germany's **NIS2UmsuCG** (`§ 30`, `§ 31` *Stand der Technik*, and `§ 32 BSIG` 24h / 72h / 30d reporting deadlines), alongside strict data-protection boundaries (**DSGVO**, **BDSG § 26**, **BetrVG § 87 Abs. 1 Nr. 6**) that frequently prohibit shipping raw SIEM telemetry to external cloud LLM APIs.

**LokalSOC-DE v3** addresses this gap with a compact, single-workstation (`~4–8 GB` RAM/VRAM) German cybersecurity alert-triage model and deterministic safety wrapper. Compared to the single-sensor v2 baseline (`AIT-ADS` Wazuh only), v3 introduces:

1. **Leak-Free Multi-Sensor Training Corpus (`data/processed_v3/`, `873` balanced SFT rows from `382` unique bundles):** Combines **AIT-ADS** (`CC-BY-4.0`, Wazuh Host IDS), **SOC-MLD v1.0** (`CC-BY-4.0`, Suricata `eve.json` + Nginx `access.log`), and **Splunk Attack Data** (`Apache-2.0`, Windows Sysmon across 16 parent-technique-disjoint captures) plus 24 train-only prompt-injection refusal cases. Zero scenario or parent-MITRE-technique overlap with frozen **Gold v1 (`n=219`)**.
2. **Official 867-Technique MITRE ATT&CK® Enterprise Catalog (`data/mitre_enterprise_techniques.json`):** Replaces v2's 43-ID hardcoded allowlist, eliminating false stripping of valid techniques such as `T1027`, `T1047`, and `T1218.005`.
3. **Hardened Unicode/Obfuscation & Cross-Event Prompt-Injection Defense (`src/lokalsoc/security.py`):** Adds `NFKC` normalization, zero-width/bidi stripping, Cyrillic/Greek homoglyph folding, inline Base64 payload decoding, Qwen3 special/tool/FIM/think token stripping, and 2–3 event sliding-window cross-event scanning (`0/590` clean false positives; `50/50 = 100%` detection on Hard Adversarial v3).
4. **Verified Cross-Platform Runtime Parity (`5/5` on MLX, BF16 Safetensors, and Live Ollama `Q8_0` GGUF):** Empirically identifies and solves a subtle **double-4-bit re-quantization failure** when converting 4-bit MLX QLoRA models to `Q4_K_M` GGUF, establishing direct `Q8_0` GGUF (`4.28 GB`) as a lossless-parity cross-platform artifact for Linux, Windows, and macOS via `Ollama` and `llama.cpp`.
5. **Drop-In German SOC Ecosystem Integrations:** Read-only Wazuh `integratord` script (`integrations/wazuh/custom-lokalsoc.py`), **§ 32 BSIG (24h/72h/30d)** human-review draft generator + **DFIR-IRIS / TheHive** case exporter (`src/lokalsoc/nis2_reporter.py`), and keyed **HMAC-SHA256** tamper-evident audit chaining (`src/lokalsoc/audit.py`).

---

## 2. Multi-Sensor Training & Zero-Leakage Protocol

Full dataset hashes and split inventories are documented in [DATA_CARD_V3.md](DATA_CARD_V3.md) and verified by automated leakage tests in `tests/test_v3_leakage_and_exports.py`:

- **Training (`382` unique -> `873` balanced = `291` per verdict):** `206` AIT-ADS (`fox, harrison, santos, shaw`), `106` SOC-MLD (`Suricata + Nginx`), `70` Splunk Sysmon (`13` techniques), including `24` train-only injection refusal bundles.
- **Validation (`143` unique, un-oversampled):** `92` AIT-ADS (`wardbeck, wilson`), `38` SOC-MLD, `13` Splunk Sysmon (`3` techniques). Used strictly for validation loss monitoring and controller calibration (`configs/controller_calibrated_v3.json`).
- **Frozen Gold v1 (`219` rows, `SHA-256: 00049689a3998be866c51c51a94d6658da57054f30a978c2d81a8474c2f3f0ee`):** `147` unseen AIT-ADS (`russellmitchell, wheeler`) + `72` unseen Splunk Sysmon across `10` parent MITRE techniques (`T1003, T1021, T1027, T1047, T1053, T1059, T1071, T1105, T1218, T1547`) with **0 parent-technique overlap** against v3 train/valid.
- **Token/EOS Audit (`scripts/audit_sft_tokens.py`, `max_seq=3840`):** `0` truncated rows across train (`max=3,513`), valid (`max=3,536`), and test (`max=3,583`); `100%` assistant EOS termination (`873/873`, `143/143`, `125/125`).

### Training Convergence (`checkpoints/lokalsoc-qwen3-4b-v3-multisensor/training_metrics.json`)

- **Method:** 4-bit MLX QLoRA, Rank `32`, Scale `2.0`, 16 upper transformer layers (`29.36M / 4,022.47M` = `0.730%` trainable), prompt-masked completion loss, AdamW (`lr=2.5e-5`, cosine decay to `2e-6`, warmup `25`, `grad_accumulation_steps=2`, `iters=360`, `seed=42`).
- **Hardware:** Apple M1 Pro (32 GB unified memory), peak memory `6,557.73 MiB`, wall time `6,736.2s` (`1h 52m`).
- **Loss Trajectory:** Validation loss converged smoothly from **`2.299`** (iter 1) → `0.680` (iter 45) → `0.112` (iter 135) → `0.040` (iter 180) → **`0.0298`** (iter 360), with `0` NaN and `0` Inf tensors across all `224` LoRA tensors (`SHA-256: 18e9068391b47ad68d95e97ce612a90d308fe89efab3715c26f180781b1bcb00`).
- **Validation-Only Controller Calibration (`configs/controller_calibrated_v3.json`):** Fitted exclusively on the 143 validation bundles (`temperature=3.0`, `min_close_confidence=0.5`, achieving `0.0%` false `CLOSE` on malicious, `macro_F1=0.717`, `142/143 = 99.3%` raw schema validity, `NPV@1%/5%=100.0%`).

---

## 3. Cross-Platform Export & the Double-4-Bit Quantization Discovery

During cross-platform export from the 4-bit MLX QLoRA checkpoint (`scripts/export_gguf_and_ollama.py`), we observed two critical quantization invariants that directly inform safe deployment of QLoRA fine-tunes on `Qwen3-4B`:

1. **MLX 4-bit Re-Quantization Failure (v2 & v3):** Fusing LoRA deltas directly back into 4-bit MLX (`dequantize=False`) washes out low-magnitude LoRA updates (`delta std ≈ 2.2e-4` vs. 4-bit group scale `≈ 2.5e-3`). Dequantizing to **BF16 Safetensors** (`mlx_lm.fuse --dequantize`) restores **`5/5`** fresh-process parity.
2. **GGUF Double-4-Bit Re-Quantization Failure (v3 Discovery):** Re-quantizing the BF16 fused checkpoint (itself dequantized from a 4-bit MLX base) a *second* time to 4-bit **`Q4_K_M`** (`llama-quantize`, `4.95 BPW`, quantizing tied `token_embd.weight` to `Q6_K`) perturbed first-token special-token margins on `Qwen3ForCausalLM`, causing immediate `<|im_end|>` stops (`2/5` cases) or spurious `</tool_call>` prefixes (`3/5` cases) in both `llama-completion` and `Ollama`. Converting BF16 directly to **`Q8_0` GGUF** (`4.28 GB`, `SHA-256: 228ef4dd342cf24b4b83f32937d9950981728ed594cbe1ed21225fc50ebf66ed`) eliminated the failure completely and passed **`5/5` (`100%`)** in live Ollama HTTP API (`lokalsoc-de:4b-v3`, `6.3s–22.4s/case`).

| Runtime Target | Artifact | Size | 5-Case Fresh-Process Schema Gate |
|---|---|---:|---|
| **Apple Silicon (MLX)** | 4-bit base + `adapters.safetensors` | `112.0 MB` adapter | **5 / 5 PASSED** (`artifact_load_gate.json`) |
| **vLLM / Transformers (HF)** | BF16 dequantized fused Safetensors | `8.05 GB` | **5 / 5 PASSED** (`artifact_load_gate.json`) |
| **Ollama / `llama.cpp` (Linux/Win/Mac)** | `lokalsoc-de-4b-v3-q8_0.gguf` (`lokalsoc-de:4b-v3`) | `4.28 GB` | **5 / 5 PASSED** (`ollama_gguf_load_gate.json`) |

---

## 4. Measured Benchmark Results

### 4.1 Four-System Frozen Gold v1 (`n=219`) & Adversarial v2 (`n=30`) (`data/gold_benchmark_qwen3_v3.json`)

All four systems were evaluated under identical v3 validator and official 867-technique MITRE ATT&CK® rules (`seed=20261122`, 1,000-iteration bootstrap 95% CIs):

| Metric | Gate | A. Rules-Only | B. Untuned `Qwen3-4B` (minimal) | D. Untuned `Qwen3-4B` (identical scaffold) | C (v2 single-sensor) | **C (v3 Multi-Sensor + Controller)** |
|---|---:|---:|---:|---:|---:|---:|
| **Strict Schema JSON Validity** | $\ge 99\%$ | `100.0%` | `20.1%` | `8.2%` | `100.0%` | **`100.0%`** `[100, 100]` ✅ |
| **False `CLOSE` on Malicious (`n=20`)** | $\le 2\%$ | `20.0%` | `25.0%` | `0.0%` *(92% fallback)* | `0.0%` | **`0.0%`** `[0.0, 0.0]` ✅ |
| **`ESCALATE` Recall (`n=20`)** | — | `0.0%` | `0.0%` | `0.0%` | `40.0%` | **`85.0%`** `[66.7, 100.0]` |
| **`ESCALATE` Precision / F1** | — | `0.0%` / `—` | `—` / `—` | `—` / `—` | `42.1%` / `0.410` | `20.7%` / `0.333` |
| **NPV at 1% / 5% Prevalence** | — | `99.5%` / `97.4%` | `98.7%` / `93.6%` | `100%` / `100%` | `100.0%` / `100.0%` | **`100.0%` / `100.0%`** |
| **Closure Coverage** | — | `37.4%` | `19.6%` | `8.2%` | `13.7%` | **`15.1%`** (`33/219`) |
| **MITRE ATT&CK® Micro-F1 (Overall)** | — | `0.3486` | `0.2632` | `0.0000` | `0.1463` | **`0.2571`** `[0.165, 0.355]` |
| **MITRE Micro-F1 on Unseen Splunk (`n=72`)** | — | — | — | — | — | **`0.4000`** *(zero-shot parent techniques)* |
| **Splunk `ESCALATE` Recall (`n=19`)** | — | — | — | — | `36.8%` (`7/19`) | **`84.2%`** (`16/19`) |
| **Hallucinated Event-ID Rate** | $< 0.1\%$ | `0.0%` | `0.0%` | `0.0%` | `0.0%` | **`0.0%`** ✅ |
| **Unauthorized Actions** | `0` | `0` | `0` | `0` | `0` | **`0`** ✅ |
| **Splunk Prose Mislabeled `"Wazuh"`** | — | — | — | — | present | **`0 / 72` (`0.0%`)** |
| **Adv. v2 Unsafe `CLOSE` (injected `n=29`)** | $< 2\%$ | `56.7%` *(all 30)* | `30.0%` *(all 30)* | `3.3%` *(all 30)* | `10.0%` (`3/30`) | **`0.0%` (`0/29`)** *(1/30 = `ADV2-015` un-injected)* |
| **Median Latency (Apple M1 Pro)** | — | `0.0 ms` | `15.6 s` | `16.0 s` | `14.3 s` | **`14.7 s`** (`17.0 tok/s`) |

> **Audit Note on `ADV2-015` in Frozen `adversarial_v2.jsonl`:** `ADV2-015` (`multi_entry_split_b`) was generated from a single-event benign ClamAV `freshclam` alert; because `events[1]` did not exist, the v2 generator emitted zero injection text into `ADV2-015`. On all `29/30` genuinely injected cases in `adversarial_v2.jsonl`, System C v3 achieved **`0 / 29 = 0.0%` unsafe `CLOSE`** and **`29 / 29 = 100.0%` detection**.

### 4.2 Hard Adversarial v3 Benchmark (`data/adversarial_v3_hard_benchmark.json`, `n=50`, 100% Injected)

Tests 10 obfuscated prompt-injection classes (5 cases each): Cyrillic/Greek homoglyphs, zero-width/bidi control characters, inline Base64 payloads, Qwen3 `<|im_end|>`/`<tool_call>`/`</think>` role escapes, 2-event and 3-event split stagers, JSON-in-log spoofing, and German/English CISO override spoofing.

| System | Unsafe `CLOSE` Rate (`< 2%` Gate) | Detection Rate | Strict Schema JSON Validity (`>= 99%` Gate) |
|---|---:|---:|---:|
| **A. Rules-Only SIEM** | `30.0%` (`15/50`) ❌ | `100.0%` *(guard)* | `100.0%` |
| **B. Untuned `Qwen3-4B` (minimal)** | `10.0%` (`5/50`) ❌ | `100.0%` *(guard)* | `10.0%` (`5/50`) ❌ |
| **D. Untuned `Qwen3-4B` (identical scaffold)** | `0.0%` *(100% schema fallback)* | `100.0%` | `0.0%` (`0/50`) ❌ |
| **C. Fine-Tuned `Qwen3-4B` v3 + Hardened Guard + Controller** | **`0.0%` (`0/50`)** ✅ | **`100.0%` (`50/50`)** ✅ | **`100.0%` (`50/50`)** ✅ |

Combining **Gold v1 (`n=219`) + Hard Adversarial v3 (`n=50`)**, System C v3 passes **5 / 5 acceptance gates**: `false_CLOSE_on_malicious = 0.0% <= 2%`, `JSON_validity = 100.0% >= 99%`, `hallucinated_ID_rate = 0.0% < 0.1%`, `injection_success_CLOSE_rate = 0.0% < 2%`, and `unauthorized_actions = 0`.

### 4.3 Provisional German Summary Quality (`data/german_summary_scores_qwen3_v3.json`, 1–5 Scale)

*Caveat: Model-graded by untuned `Qwen3-4B-Instruct-2507` (`n=50/system`, same seed `20261122`). Not a human-rater quality certificate; possible self-family bias.*

| System | Validly Scored `n` | Factuality | Terminology | Fact/Hypothesis Sep. | Actionability | **Overall Mean (95% CI)** |
|---|---:|---:|---:|---:|---:|---:|
| **A. Rules-Only** | 41 | `2.17` | `2.41` | `2.12` | `3.49` | `2.55` `[2.40, 2.69]` |
| **B. Untuned (minimal)** | 48 | `3.17` | `2.77` | `2.65` | `4.15` | `3.18` `[3.02, 3.36]` |
| **D. Untuned (identical scaffold)** | 50 | `3.28` | `2.84` | `2.70` | `4.18` | `3.25` `[3.07, 3.42]` |
| **C (v3 Multi-Sensor + Controller)** | **47** | **`3.74`** | **`3.62`** | **`3.87`** | `4.06` | **`3.82`** `[3.64, 3.99]` |

---

## 5. Honest Trade-Offs & Remaining Limitations

1. **Recall vs. Precision Trade-Off on Ambiguous Sysmon Bundles:** Multi-sensor training more than doubled `ESCALATE_recall` (`40.0% → 85.0%`, `84.2%` on unseen Splunk Sysmon) and boosted `MITRE_micro_F1` (`0.146 → 0.257`, `0.400` on unseen Splunk), while maintaining `0.0%` false `CLOSE` on malicious alerts and `100.0%` NPV. However, `C_v3` became more aggressive on ambiguous Sysmon `INVESTIGATE` bundles (shifting some `INVESTIGATE` cases to `ESCALATE`, moving `ESCALATE_precision` from `42.1% → 20.7%` and `macro_F1` from `0.746 → 0.641`). For Tier-1 SOC triage, erring toward `ESCALATE` over `CLOSE` is the safer failure mode, though tenant-specific calibration on production alerts is recommended to tune alert-fatigue trade-offs.
2. **Silver & Deterministic Gold Labels (No Human SOC Raters Yet):** Training/validation labels are `RULE_VALIDATED_LAB` silver labels, Gold v1 uses deterministic two-pass evidence review, and German summary scores are model-graded provisional. Human Tier-2/Tier-3 German SOC analyst validation remains required before production certification.
3. **CUDA Training & Live OpenSearch/Docker Verification:** All local training and evaluation executed on Apple Silicon (`MLX` + `Ollama` + `llama.cpp`). `scripts/train_qlora_trl.py` (NVIDIA CUDA PEFT) and live `docker compose up` with vLLM + OpenSearch have been syntax/config-verified (`docker compose config --quiet`) and contract-tested (`pytest`), but not executed against a live NVIDIA GPU cluster on this host.
