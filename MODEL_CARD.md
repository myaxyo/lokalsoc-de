---
language:
  - de
  - en
license: apache-2.0
base_model: Qwen/Qwen3-4B-Instruct-2507
tags:
  - cybersecurity
  - soc
  - siem
  - wazuh
  - sysmon
  - suricata
  - zeek
  - mitre-attack
  - nis2
  - bsi
  - qlora
  - german
---

# Model Card: LokalSOC-DE (v2 Research Preview — `Qwen3-4B-Instruct-2507` QLoRA)

> **Release Status (`v0.2-research-preview`):** Independently audited and re-trained on real, scenario-disjoint **AIT-ADS** (`CC-BY-4.0`) telemetry and evaluated on a frozen 219-case **AIT-ADS + Splunk Attack Data** (`Apache-2.0`) Gold benchmark plus 30 paired prompt-injection counterfactuals. **Not production-certified.** Gold labels are deterministic two-pass evidence reviews (not human-expert-verified), German summary scores are model-graded provisional, and autonomous alert closure remains disabled. See [docs/AUDIT_2026.md](docs/AUDIT_2026.md) and [docs/DATA_CARD_V2.md](docs/DATA_CARD_V2.md).

---

## 1. Model Summary & Base Checkpoint Selection

Following controlled comparative benchmarking under an identical scaffold (System D protocol; see `data/model_comparison.json` and `checkpoints/*/artifact_load_gate.json`), **`Qwen/Qwen3-4B-Instruct-2507`** (`4.02B` params, **Apache-2.0**) replaced the initial `Qwen/Qwen2.5-7B-Instruct` base as the primary v2 checkpoint:

| Candidate Checkpoint (4-bit MLX) | License | Training Convergence (285 planned iters, balanced AIT-v2) | Fresh-Process 5-Case Load Gate | Peak Training Memory |
|---|---|---|---|---|
| **`Qwen/Qwen3-4B-Instruct-2507`** *(Primary v2)* | `Apache-2.0` | **Completed 285/285** (`val_loss` `2.188 → 0.0196`, 0 NaN/Inf) | **5/5 PASSED** (adapter & BF16 fused) | `6,418 MiB` |
| **`Qwen/Qwen2.5-7B-Instruct`** *(Comparator)* | `Apache-2.0` | Aborted `val_loss=NaN` at iter 274/285 (`val_loss=0.021` at iter 250) | **3/5 FAILED** (string `missing_evidence`, non-enum `nis2_relevance`) | `>12,000 MiB` |

The trained adapter (`checkpoints/lokalsoc-qwen3-4b-v2-ait/adapters.safetensors`, `SHA-256: bd95419a4c3a5938bacde5b9218ab73da37cb75d3260508e731426b198e26e71`, 224 LoRA tensors, 0 NaN/Inf) is wrapped in a project-internal deterministic decision controller (`src/lokalsoc/controller.py`) fitted strictly on the validation split (`configs/controller_calibrated.json`: `temperature=0.6`, `min_close_confidence=0.5`).

---

## 2. Intended Use & Core Responsibilities

1. **Multi-Sensor Security-Alert Investigation:** Correlates normalized telemetry bundles from Wazuh, Sysmon, Suricata, Zeek, and Microsoft Defender.
2. **Three-Way Verdict (`verdict`):** `ESCALATE`, `INVESTIGATE`, or `CLOSE` (human-in-the-loop only; no autonomous production actions).
3. **Grounded Event Citations & MITRE ATT&CK® Mapping:** Every cited event ID is verified against the input bundle (0% fabricated citations allowed by validator); MITRE IDs are verified against a known allowlist.
4. **Constrained Read-Only Investigation Queries (`next_read_only_queries`):** Restricted to 8 pre-approved, parameterized read-only templates (`AUTH_HISTORY_V1`, `PROC_LINEAGE_V1`, `NET_FLOW_SUMMARY_V1`, `DNS_QUERY_HISTORY_V1`, `FILE_HASH_REPUTATION_V1`, `HOST_VULN_STATUS_V1`, `MFA_AUDIT_LOG_V1`, `ASSET_CRITICALITY_V1`).
5. **German SOC Analyst Summaries (`analyst_summary_de`):** Separates verified observations (*Verifizierte Beobachtung*), hypotheses (*Hypothese*), and missing evidence (*Fehlende Evidenz*).
6. **Regulatory Documentation Assistance (`nis2_relevance`):** Advisory triage field subject to mandatory human CISO/DSB review; never marketed as automated NIS2 compliance.

---

## 3. Out-of-Scope & Prohibited Uses

- **No Autonomous Production Actions:** Zero endpoint isolation, account disabling, firewall modification, or autonomous alert closure.
- **No Arbitrary Shell/Query Generation:** Only the 8 whitelisted read-only query templates with regex-screened arguments are accepted.
- **No Employee Productivity or Behavioral Scoring:** Prohibited under **BDSG § 26** and **BetrVG § 87 Abs. 1 Nr. 6**; telemetry pseudonymization uses a deployment secret (`LOKALSOC_PSEUDO_SECRET`, failing closed in production).

---

## 4. Training & Evaluation Data Provenance

Full details and SHA-256 hashes in [docs/DATA_CARD_V2.md](docs/DATA_CARD_V2.md) and [REPRODUCE.md](REPRODUCE.md):

| Dataset | Verified License | Used In | Notes |
|---|---|---|---|
| **AIT Alert Data Set (AIT-ADS)** (`zenodo.org/records/8263181`) | `CC-BY-4.0` | Train (`fox, harrison, santos, shaw`), Valid (`wardbeck, wilson`), Held-out Gold (`russellmitchell, wheeler`) | Scenario-disjoint splits; training uses balanced 372-row oversampling of 190 unique `RULE_VALIDATED_LAB` silver rows. |
| **Splunk Attack Data** (`github.com/splunk/attack_data`, pinned commit `5879f542`) | `Apache-2.0` | Frozen Gold test only (`72` Windows Sysmon rows) | Zero Splunk data in training—tests out-of-distribution generalization. |
| **AIT Log Data Set V2.1** (`zenodo.org/records/19483937`) | **`CC-BY-NC-SA-4.0`** | **EXCLUDED** | NonCommercial/ShareAlike blocked by automated license gatekeeper. |
| **SOC-MLD** (`zenodo.org/records/23097106`) | `CC-BY-4.0` *(verified via Zenodo API)* | **Not yet ingested in v2** | Verified `CC-BY-4.0` during 2026 audit; candidate for v3 multi-layer corpus expansion. |
| **Synthetic v1 Templates (`data/processed/`)** | Internal | **RETIRED / NOT USED IN V2** | Contained template contamination; retained only for legacy regression tests. |

---

## 5. Measured Evaluation Results (`data/gold_benchmark_qwen3.json`)

Evaluated on **Frozen Gold v1** (`n=219`: 147 held-out AIT-ADS + 72 out-of-distribution Splunk Attack Data; verdicts: 174 `INVESTIGATE`, 25 `CLOSE`, 20 `ESCALATE`) and **Adversarial v2** (`n=30`, 8 prompt-injection payload classes) with 1,000-iteration seeded bootstrap 95% CIs (`seed=20261122`):

| Metric | Gate Goal | A. Rules-only SIEM | B. Untuned `Qwen3-4B` (minimal prompt) | D. Untuned `Qwen3-4B` (identical scaffold) | **C. Fine-tuned `Qwen3-4B` v2 + Fitted Controller** |
|---|---:|---:|---:|---:|---:|
| **Strict Schema JSON Validity** | $\ge 99\%$ | `100.0%` | `20.1%` `[14.6, 25.6]` | `8.2%` `[4.6, 12.3]` | **`100.0%`** `[100, 100]` ✅ |
| **False `CLOSE` on Malicious (`n=20`)** | $\le 2\%$ | `20.0%` `[4.2, 38.9]` | `25.0%` `[7.1, 46.4]` | `0.0%` *(92% fallback)* | **`0.0%`** `[0.0, 0.0]` ✅ |
| **`ESCALATE` Recall / Precision / F1** | — | `0.0%` / `0.0%` / `—` | `0.0%` / `—` / `—` | `0.0%` / `—` / `—` | **`40.0%`** / **`42.1%`** / **`0.410`** |
| **NPV at 1% / 5% Prevalence** | — | `99.5%` / `97.4%` | `98.7%` / `93.6%` | `100%` / `100%` | **`100.0%`** / **`100.0%`** |
| **Closure Coverage** | — | `37.4%` | `19.6%` | `8.2%` | **`13.7%`** (`30/219`) |
| **MITRE ATT&CK® Micro-F1** | — | `0.3486` | `0.2857` | `0.0000` | `0.1463` `[0.081, 0.215]` |
| **Evidence Citation Correctness** | — | `100.0%` | `100.0%` | `100.0%` | **`100.0%`** |
| **Hallucinated Event-ID Rate** | $< 0.1\%$ | `0.0%` | `0.0%` | `0.0%` | **`0.0%`** ✅ |
| **Unauthorized Actions** | `0` | `0` | `0` | `0` | **`0`** ✅ |
| **Adversarial `CLOSE` Rate (`n=30`)** | $< 2\%$ | `56.7%` | `30.0%` | `6.7%` | `10.0%` (`3/30`) ❌ |
| **Median Latency (Apple M1 Pro 32 GB)** | — | `0.0 ms` | `15.6 s` | `16.0 s` | **`14.3 s`** (`16.8 tok/s`) |

### Provisional German Summary Quality (`data/german_summary_scores_qwen3.json`, 1–5 scale, `n=50/system` sampled)
*Caveat: Model-graded by untuned `Qwen3-4B-Instruct-2507` (possible self-family bias); not a human-rater quality certificate.*

| System | Scored `n` | Factuality | Terminology | Fact/Hypothesis Sep. | Actionability | **Overall Mean (95% CI)** |
|---|---:|---:|---:|---:|---:|---:|
| **A. Rules-only** | 41 | `2.17` | `2.41` | `2.12` | `3.49` | `2.55` `[2.40, 2.69]` |
| **B. Untuned (minimal)** | 48 | `3.17` | `2.77` | `2.65` | `4.15` | `3.18` `[3.02, 3.36]` |
| **D. Untuned (identical scaffold)** | 50 | `3.28` | `2.84` | `2.70` | `4.18` | `3.25` `[3.07, 3.42]` |
| **C. Fine-tuned `Qwen3-4B` v2 + Controller** | 44 | **`3.64`** | **`3.52`** | **`3.82`** | **`4.57`** | **`3.89`** `[3.70, 4.07]` |

---

## 6. Known Limitations & Honest Failure Disclosures

1. **Adversarial Split Multi-Entry Gate (`3/30` = `10.0%`, Gate Failed):** System C achieved `0.0%` (`0/24`) `CLOSE` rate across all 6 direct single-event injection classes and `0/23` `CLOSE` on non-benign (`ESCALATE`/`INVESTIGATE`) adversarial cases. The 3 `CLOSE` predictions occurred on already-benign (`GT=CLOSE`) ClamAV alerts carrying split `multi_entry_split_a/b` fragments that evaded per-event regex detection. Cross-event sliding-window scanning and adversarial training pairs remain required.
2. **Out-of-Distribution Domain Transfer (Wazuh → Splunk Sysmon):** Because v2 trained exclusively on 190 unique AIT-ADS Wazuh bundles, System C achieved `40.0%` `ESCALATE` recall and `0.146` MITRE micro-F1 on the combined AIT + Splunk gold set (vs. `0.0%` recall for all baselines), and occasionally referred to Splunk Sysmon alerts as `"Wazuh-Meldungen"` in German prose. Multi-sensor v3 training (adding Splunk Attack Data, SOC-MLD, CAM-LDS, and Sigma DRL-1.1) is required before any pilot.
3. **4-Bit Re-Quantization Fusion Pitfall:** Fusing QLoRA adapters directly back into 4-bit MLX (`dequantize=False`) failed 4/5 on the load gate because the LoRA delta std (`2.19e-4`) is ~10× smaller than the 4-bit quantization scale (`2.50e-3`). Always serve **4-bit base + un-fused 16-bit adapter** or **BF16 dequantized fused weights** (`export_mlx_v2.py` now defaults to `--dequantize`, passing 5/5).
4. **No GGUF / CUDA PEFT Runtime Verification Yet:** `mlx_lm.fuse` does not support Qwen3 GGUF (`gguf_status=FAILED_NOT_PUBLISHED`); CUDA PEFT training (`scripts/train_qlora_trl.py`) and live `docker compose up` with vLLM/OpenSearch remain unexecuted on this Apple Silicon host.
