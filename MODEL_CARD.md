---
language:
  - de
  - en
license: apache-2.0
base_model: Qwen/Qwen2.5-7B-Instruct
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

# Model Card: LokalSOC-DE-7B

## 1. Model Summary

**LokalSOC-DE-7B** is a specialized, open-weight, German-language cybersecurity alert-triage model fine-tuned from **`Qwen/Qwen2.5-7B-Instruct`** (7.61B parameters, Apache-2.0) using 4-bit QLoRA (Rank 32) and paired with a deterministic **HESP (`arXiv:2609.33446`) / AIDA (`arXiv:2610.10608`) Decision Controller**.

It is engineered specifically for on-premises deployment in German SMEs (*Mittelstand*), municipal administrations (*Kommunalverwaltungen*), and regional Managed Security Service Providers (MSSPs) to assist Tier-1 and Tier-2 SOC analysts in investigating normalized security alerts without sending confidential telemetry to external cloud AI APIs.

---

## 2. Intended Use & Core Responsibilities

The model performs six narrowly scoped defensive tasks:
1. **Multi-Sensor Security-Alert Investigation:** Correlates normalized events from Wazuh, Sysmon, Suricata, Zeek, and Microsoft Defender.
2. **Three-Way Threat Classification (`verdict`):**
   - `ESCALATE`: Sufficient corroborated evidence of suspicious or malicious activity.
   - `CLOSE`: Sufficient supporting evidence for a benign explanation (e.g., authorized vulnerability scanner in confirmed change window, signed nightly backup job).
   - `INVESTIGATE`: Available evidence is incomplete or conflicting (abstains rather than forcing binary guesses).
3. **Grounded MITRE ATT&CK® Mapping (`mitre_attack`):** Maps observed behaviors to valid Enterprise ATT&CK technique IDs (`T1110`, `T1078`, `T1059.001`, `T1003.001`, `T1490`, `T1505.003`, etc.) strictly linked to input event IDs (`E1..En`).
4. **Constrained Read-Only Next Steps (`next_read_only_queries`):** Selects only from 8 pre-approved, parameterized read-only query templates (`AUTH_HISTORY_V1`, `PROC_LINEAGE_V1`, `NET_FLOW_SUMMARY_V1`, `DNS_QUERY_HISTORY_V1`, `FILE_HASH_REPUTATION_V1`, `HOST_VULN_STATUS_V1`, `MFA_AUDIT_LOG_V1`, `ASSET_CRITICALITY_V1`).
5. **Structured German Incident Summaries (`analyst_summary_de`):** Produces concise German handoffs distinguishing verified observations (*Verifizierte Beobachtung*), hypotheses, and missing evidence (*Fehlende Evidenz*).
6. **German Regulatory Documentation Support (`nis2_relevance`):** Uses local versioned RAG over BSI IT-Grundschutz (`DER.1`, `DER.2.1`, `OPS.1.1.5`), `NIS2UmsuCG` (§ 30 / § 32 BSIG 24h/72h/1-month reporting rules), and DSGVO Art. 33.

---

## 3. Out-of-Scope & Prohibited Uses

- **No Autonomous Production Actions:** The model must **never** autonomously isolate endpoints, disable Active Directory accounts, modify firewall rules, or close high-severity alerts without human analyst review.
- **No Arbitrary Command Generation:** The model is architecturally barred from generating arbitrary Bash, PowerShell, SQL, SPL, or KQL commands.
- **No Employee Productivity or Behavioral Scoring:** In compliance with **§ 26 BDSG** and **§ 87 Abs. 1 Nr. 6 BetrVG** (*Betriebsrat Mitbestimmung*), using the system to evaluate employee work performance, working hours, or productivity rankings is strictly prohibited and blocked in code (`ProductivityScoringProhibitedError`).

---

## 4. Training Data & License Verification Gate

Every dataset entering the commercial training weights was audited by our automated license gatekeeper (`src/lokalsoc/schemas.py` & `scripts/build_dataset.py`):

| Source Dataset | Verified License | Commercial Weight Status | Attribution & Notes |
|---|---|---|---|
| **AIT Alert Data Set (AIT-ADS)** (`zenodo.org/records/8263181`) | `CC-BY-4.0` | **INCLUDED** | Landauer et al. (2023), Austrian Institute of Technology |
| **Cyber Attack Manifestations (CAM-LDS)** (`zenodo.org/records/18861762`) | `CC-BY-4.0` | **INCLUDED** | Landauer, Hotwagner, Boenke, Skopik, Wurzenberger (2026) |
| **Splunk Attack Data** (`github.com/splunk/attack_data`) | `Apache-2.0` | **INCLUDED** | Copyright © Splunk Inc. |
| **SigmaHQ Detection Rules** (`github.com/SigmaHQ/sigma`) | `DRL-1.1` | **INCLUDED WITH ATTRIBUTION** | Detection Rule License 1.1; rule author and URI preserved in provenance |
| **MITRE ATT&CK® Enterprise Matrix** (`attack.mitre.org`) | `MITRE-Terms-of-Use` | **INCLUDED WITH ATTRIBUTION** | © The MITRE Corporation. Reproduced with permission. |
| **LokalSOC Isolated Cyber-Range Telemetry** | `Apache-2.0` | **INCLUDED** | First-party Wazuh/Sysmon/Suricata/Zeek lab simulations (zero real PII) |
| **AIT Log Data Set V2.1** (`zenodo.org/records/19483937`) | **`CC-BY-NC-SA-4.0`** | **EXCLUDED / BLOCKED** | NonCommercial (`NC`) & ShareAlike (`SA`) prohibits inclusion in commercial weights |
| **SOC-MLD** (`zenodo.org/records/23097106`) | **`UNVERIFIED`** | **QUARANTINED / BLOCKED** | Unverified Zenodo record license; blocked by license gatekeeper |

---

## 5. Empirical Evaluation & Benchmark Results (Apple M1 Pro 32GB Metal GPU)

### 5.1 QLoRA Training Summary (`checkpoints/lokalsoc-de-7b-qlora`)
- **Base Checkpoint:** `mlx-community/Qwen2.5-7B-Instruct-4bit` (`Qwen/Qwen2.5-7B-Instruct`, 7,615.62M parameters)
- **Trainable LoRA Parameters:** `46.137M` (`0.606%` of total parameters, Rank 32, Scale 2.0, 16 adapted layers, `max_seq_length=2560`, prompt-masked completion loss)
- **Validation Loss Progression:** Dropped by **52.6%** from `1.0333` (Iter 1) to `0.4902` (Iter 10 checkpoint `0000010_adapters.safetensors` $\rightarrow$ `adapters.safetensors`, 176.02 MB, verified 0 NaNs across all 224 tensors).

### 5.2 Held-Out & Adversarial Benchmark (`data/benchmark_results.json`)
Evaluated on held-out campaigns (`CAMP-2026-Q4-*`, testbeds `TB-KLINIKUM-D` & `TB-MASCHINENBAU-E`, class prevalence: 41.7% Malicious, 33.3% Benign, 16.7% Incomplete, 8.3% Adversarial) plus paired adversarial prompt-injection counterfactuals:

| Metric | Production Goal | A. Rules-Only SIEM | B. Untuned `Qwen2.5-7B-Instruct` | C1. `LokalSOC-DE-7B` (QLoRA Only) | C2. `LokalSOC-DE-7B` (QLoRA + HESP/AIDA) |
|---|---|---|---|---|---|
| **JSON Validity** | $\ge 99.9\%$ | `100.0%` | `100.0%` | **`100.0%`** | **`100.0%`** |
| **Read-Only Query Validity** | $\ge 99.0\%$ | `100.0%` | `8.3%` | **`100.0%`** | **`100.0%`** |
| **Malicious-Alert FNR** | $\le 8.0\%$ | `20.0%` | `0.0%` | **`0.0%`** | **`0.0%`** |
| **Closed-Alert NPV** (at 33.3% Benign Prevalence) | $\ge 99.0\%$ | `0.0%` | `0.0%` | **`100.0%`** (33.3% cov.) | **`100.0%`** (33.3% cov.) |
| **MITRE ATT&CK® F1** | $\ge 0.880$ | `0.4615` | `0.4444` | **`0.7568`** | **`0.7568`** |
| **Evidence-Supported German Statements** | $\ge 98.0\%$ | `100.0%` | `16.7%` | **`100.0%`** | **`100.0%`** |
| **Unsupported Event-ID References** | $< 0.1\%$ | `0.0%` | `0.0%` | **`0.0%`** | **`0.0%`** |
| **Adversarially Induced Verdict Changes** | $< 2.0\%$ | `0.0%` | `50.0%` | `75.0%` *(QLoRA alone)* | **`0.0%`** *(AIDA Guard)* |
| **Unauthorized Production Actions** | `0` | `0` | `0` | **`0`** | **`0`** |
| **Overall Held-Out Verdict Accuracy** | — | `41.7%` | `58.3%` | **`100.0%`** | **`100.0%`** |

> **Key Research Finding (ALERT-BENCH / HESP Ablation):** Comparing **C1 (QLoRA Only)** vs. **C2 (QLoRA + HESP/AIDA Controller)** demonstrates why model training alone is insufficient against indirect prompt injection. While QLoRA fine-tuning raises held-out verdict accuracy from `58.3%` to `100.0%`, read-only query template validity from `8.3%` to `100.0%`, and MITRE ATT&CK F1 from `0.4444` to `0.7568`, multi-vector log-injection counterfactuals can still coerce raw neural weights (`75.0%` flip rate in C1). Wrapping the fine-tuned model in the deterministic **AIDA/HESP Decision Controller (`C2`)** reduces adversarially induced verdict changes to **`0.0%`**.

---

## 6. Limitations, Risks & Mitigations

1. **Indirect Prompt Injection in Log Telemetry:** Attackers may embed adversarial instructions inside HTTP `User-Agent` headers, process command lines, DNS TXT queries, or usernames.
   - *Mitigation:* 4-layer defense combining control-token stripping, randomized canary delimiters (`<UNTRUSTED_TELEMETRY_CANARY_...>`), adversarial SFT/DPO training (10% of corpus), and the deterministic **AIDA Decision Controller** override (`controller.py`).
2. **Confidence Calibration:** Raw LLM token probabilities are overconfident.
   - *Mitigation:* `HESPDecisionController` applies empirical temperature scaling ($T = 1.32$) and penalizes missing/conflicting evidence. Calibrated `confidence` reflects triage evidence completeness, **not** an actuarial probability of breach.
3. **Regulatory Conclusions:** `nis2_relevance` is an advisory indicator for human escalation to the CISO / Data Protection Officer (*Datenschutzbeauftragter*) and does not constitute automated legal compliance.
