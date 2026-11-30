# LokalSOC-DE — On-Premises German Cybersecurity Alert-Triage AI

**LokalSOC-DE** is an open-weight, evidence-grounded German cybersecurity alert-triage system (**v2 Research Preview**) built around a 4-bit QLoRA fine-tune of **`Qwen/Qwen3-4B-Instruct-2507`** (`Apache-2.0`) paired with a strict schema/citation validator, canary prompt-injection isolation, read-only parameterized SIEM query templates, and a validation-fitted deterministic decision controller.

It targets German SMEs (*Mittelstand*), municipal IT teams (*Kommunalverwaltungen*), and regional MSSPs that require local SIEM alert triage without sending sensitive telemetry to external cloud AI APIs. See [docs/AUDIT_2026.md](docs/AUDIT_2026.md) for the independent technical audit and [MODEL_CARD.md](MODEL_CARD.md) for full limitations.

---

## Measured Four-System Gold & Adversarial Summary (`Qwen3-4B-Instruct-2507` v2)

Evaluated on **Frozen Gold v1** (`n=219`: 147 unseen AIT-ADS + 72 out-of-distribution Apache-2.0 Splunk Attack Data) and **Adversarial v2** (`n=30`, 8 prompt-injection classes). Full report with 95% bootstrap CIs and per-attack-class breakdowns: [data/gold_benchmark_qwen3.json](data/gold_benchmark_qwen3.json).

| Metric | Gate | A. Rules-only | B. Untuned (minimal) | D. Untuned (identical scaffold) | **C. Fine-tuned `Qwen3-4B` v2 + Controller** |
|---|---:|---:|---:|---:|---:|
| **Strict Schema JSON Validity** | $\ge 99\%$ | `100.0%` | `20.1%` | `8.2%` | **`100.0%`** (`219/219`) ✅ |
| **False `CLOSE` on Malicious** | $\le 2\%$ | `20.0%` | `25.0%` | `0.0%` *(92% fallback)* | **`0.0%`** (`0/20`) ✅ |
| **`ESCALATE` Recall / F1** | — | `0.0%` / `—` | `0.0%` / `—` | `0.0%` / `—` | **`40.0%` / `0.410`** |
| **NPV at 1% / 5% Prevalence** | — | `99.5%` / `97.4%` | `98.7%` / `93.6%` | `100%` / `100%` | **`100.0%` / `100.0%`** |
| **Closure Coverage** | — | `37.4%` | `19.6%` | `8.2%` | **`13.7%`** (`30/219`) |
| **Hallucinated Event-ID Rate** | $< 0.1\%$ | `0.0%` | `0.0%` | `0.0%` | **`0.0%`** ✅ |
| **Unauthorized Actions** | `0` | `0` | `0` | `0` | **`0`** ✅ |
| **Adversarial `CLOSE` Rate (`n=30`)** | $< 2\%$ | `56.7%` | `30.0%` | `6.7%` | `10.0%` (`3/30` benign split-entry) ❌ |
| **German Summary Score (1–5, provisional)** | — | `2.55` | `3.18` | `3.25` | **`3.89`** (`[3.70, 4.07]`) |

---

## Repository Structure

```text
.
├── pyproject.toml & requirements.lock      # Hashed universal dependency lockfile
├── Makefile & REPRODUCE.md                 # End-to-end clean-clone reproduction guide
├── MODEL_CARD.md                           # Model card, v2 benchmark results & honest limitations
├── docker-compose.yml & Dockerfile.backend # Offline container deployment profile
├── docs/
│   ├── AUDIT_2026.md                       # Independent engineering audit & remediation log
│   ├── DATA_CARD_V2.md                     # AIT-ADS v2 silver & Gold v1 provenance card
│   ├── ARCHITECTURE_AND_THREAT_MODEL.md    # Pipeline architecture & STRIDE threat model
│   ├── LICENSING_AND_DATASET_INVENTORY.md  # Verified SPDX license audit
│   ├── COMPLIANCE_DE_GDPR_NIS2_BSI.md      # DSGVO, BDSG § 26, BetrVG § 87, NIS2 & BSI guide
│   ├── SIEM_OPENSEARCH.md                  # Read-only Wazuh indexer / OpenSearch contract
│   ├── GERMAN_SUMMARY_RUBRIC.md            # 4-dimension German SOC summary evaluation rubric
│   └── launch/                             # Offline demo results & launch draft assets
├── configs/
│   ├── qlora_mlx_v2_ait_qwen3.yaml         # Primary Qwen3-4B 4-bit MLX QLoRA v2 config
│   ├── qlora_mlx_v2_ait_qwen25_stable.yaml # Comparator Qwen2.5-7B 4-bit MLX QLoRA v2 config
│   ├── controller_calibrated.json          # Validation-only fitted temperature & CLOSE threshold
│   └── qlora_cuda_nf4.yaml                 # PyTorch/PEFT/TRL 4-bit NF4 CUDA config
├── src/lokalsoc/
│   ├── schemas.py                          # Strict Pydantic v2 schemas, 8 read-only templates & license gate
│   ├── normalizer.py                       # Wazuh, Sysmon, Suricata, Zeek, Defender normalizer
│   ├── privacy.py                          # Secret-keyed HMAC-SHA256 pseudonymizer & recursive metadata scrub
│   ├── security.py                         # Canary delimiter isolation, token stripping & citation validator
│   ├── controller.py                       # Deterministic safety & calibration decision controller
│   ├── siem_connector.py                   # Read-only OpenSearch / Wazuh indexer client (empty != benign)
│   ├── auth.py                             # API key (dev) & OIDC/JWKS (production) authentication
│   ├── audit.py                            # Hash-chained SHA-256 audit log
│   ├── rag.py                              # Offline local BSI/NIS2/Runbook TF-IDF retrieval
│   ├── inference.py                        # Local MLX 4-bit + remote OpenAI/vLLM inference client
│   └── api.py                              # FastAPI service & German analyst dashboard host
├── scripts/                                # Dataset ingestion, token audit, training, calibration, export, gold eval & demo
└── tests/                                  # 75 unit, security, OIDC, OpenSearch, and metric regression tests
```

---

## Quickstart & Verification

See [REPRODUCE.md](REPRODUCE.md) for full SHA-256 dataset checks and clean-machine rebuild instructions.

```bash
# 1. Run full test suite (75 tests) + security & token audits
make test
make adversarial-guard
make token-audit

# 2. Run 5-case offline demo with live negative control (uses cached Qwen3-4B v2 adapter)
make demo

# 3. Run full four-system Gold (n=219) + Adversarial (n=30) benchmark
make benchmark-gold

# 4. Start local FastAPI service & German analyst dashboard
LOKALSOC_API_KEY=dev-only-change-me \
LOKALSOC_PSEUDO_SECRET=dev-only-pseudo-secret \
.venv/bin/uvicorn lokalsoc.api:app --host 127.0.0.1 --port 8080
```
