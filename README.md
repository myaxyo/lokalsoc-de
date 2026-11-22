# LokalSOC-DE-7B — German Cybersecurity SOC Alert Triage AI

**LokalSOC-DE-7B** is an on-premises, evidence-grounded German cybersecurity model fine-tuned from **`Qwen/Qwen2.5-7B-Instruct`** (Apache-2.0) via 4-bit QLoRA and wrapped in a deterministic **HESP (`arXiv:2609.33446`) / AIDA (`arXiv:2610.10608`) Decision Controller**.

It assists German SMEs (*Mittelstand*), municipal IT teams, and regional MSSPs in triaging multi-sensor alerts (Wazuh, Sysmon, Suricata, Zeek, Microsoft Defender) while preserving GDPR/DSGVO privacy, *Betriebsrat* co-determination boundaries (BetrVG § 87 Abs. 1 Nr. 6), and NIS2 / BSI IT-Grundschutz documentation standards.

---

## Repository Structure

```text
.
├── pyproject.toml                          # Python package & dependency specification
├── MODEL_CARD.md                           # Model card, licensing, limitations & evaluation summary
├── docker-compose.yml                      # On-premises offline Docker deployment (PostgreSQL + vLLM + FastAPI)
├── Dockerfile.backend                      # Backend & German Analyst Dashboard container definition
├── docs/
│   ├── ARCHITECTURE_AND_THREAT_MODEL.md    # 9-stage pipeline architecture, model trade-offs & STRIDE threat model
│   ├── LICENSING_AND_DATASET_INVENTORY.md  # Verified SPDX license audit (CC-BY-NC-SA-4.0 block, DRL-1.1 attribution)
│   ├── COMPLIANCE_DE_GDPR_NIS2_BSI.md      # DSGVO, BDSG § 26, BetrVG § 87, NIS2UmsuCG § 32 & EU AI Act guide
│   └── HARDWARE_BUDGET_AND_MSSP_ROADMAP.md # M1 Pro 32GB & 24GB+ NVIDIA GPU sizing, budget & 16-week MSSP roadmap
├── configs/
│   ├── qlora_mlx_m1pro.yaml                # Apple Silicon Metal 4-bit QLoRA config (Rank 32, max_seq 2560)
│   ├── qlora_cuda_nf4.yaml                 # PyTorch/PEFT/TRL 4-bit NF4 QLoRA config (Rank 32 & Rank 64)
│   └── dpo_preference.yaml                 # Stage 3 Direct Preference Optimization (DPO) config
├── data/
│   ├── manifest.json                       # License-verified dataset manifest & campaign split boundaries
│   ├── raw_samples/                        # Genuine multi-sensor sample alert payloads
│   ├── processed/                          # Validated train.jsonl, valid.jsonl, test_heldout.jsonl, dpo_pairs.jsonl
│   └── mlx_sft/                            # Chat-formatted SFT splits for local 4-bit QLoRA fine-tuning
├── checkpoints/
│   └── lokalsoc-de-7b-qlora/               # Trained LoRA adapter weights (adapters.safetensors) & metrics
├── src/lokalsoc/
│   ├── schemas.py                          # Strict Pydantic v2 schemas, 8 read-only query templates & license gate
│   ├── normalizer.py                       # Wazuh, Sysmon, Suricata, Zeek, Defender normalizer
│   ├── privacy.py                          # DSGVO HMAC-SHA256 pseudonymizer & BetrVG employee-scoring guard
│   ├── security.py                         # Canary delimiter prompt-injection defense & referential integrity validator
│   ├── rag.py                              # Local versioned BSI IT-Grundschutz, NIS2, DSGVO & Runbook RAG engine
│   ├── controller.py                       # HESP stopping/probing policy, AIDA injection guard & temperature calibration
│   ├── baseline_rules.py                   # System A: Deterministic Rules-Only SIEM Baseline
│   ├── inference.py                        # Local 4-bit 7B LLM inference engine (MLX Metal / vLLM / PEFT)
│   ├── audit.py                            # Tamper-evident SHA-256 hash-chained SQLite/PostgreSQL audit trail
│   ├── siem_connector.py                   # Read-only parameterized SIEM query template executor
│   └── api.py                              # FastAPI service & German SOC Analyst Dashboard host
├── scripts/
│   ├── build_dataset.py                    # Dataset builder with license gatekeeper & campaign/testbed/time isolation
│   ├── train_qlora_mlx.py                  # Local Apple Silicon Metal 4-bit QLoRA training script
│   ├── train_qlora_trl.py                  # CUDA PyTorch/PEFT/TRL 4-bit NF4 QLoRA & DPO training script
│   ├── evaluate_benchmark.py               # 3-System + Ablation benchmark & paired adversarial prompt-injection suite
│   └── run_vertical_slice.py               # End-to-end vertical slice runner on genuine multi-sensor alert
├── frontend/
│   ├── index.html                          # Self-contained German SOC Analyst Dashboard UI
│   ├── package.json                        # React + TypeScript frontend package manifest
│   └── src/App.tsx                         # Typed React + TypeScript SOC triage component
└── tests/                                  # Pytest suite covering schemas, privacy, injection security, RAG & audit
```

---

## Quickstart & Reproducible Execution

```bash
# 1. Run unit and security test suite
.venv/bin/pytest -v

# 2. Build license-gated, campaign-isolated datasets (40% malicious, 30% benign, 20% incomplete, 10% adversarial)
.venv/bin/python scripts/build_dataset.py --total-examples 300 --seed 42

# 3. Train 4-bit QLoRA adapter on Qwen2.5-7B-Instruct-4bit (saves checkpoints/lokalsoc-de-7b-qlora/adapters.safetensors)
.venv/bin/python scripts/train_qlora_mlx.py --iters 25

# 4. Run end-to-end vertical slice on a genuine Wazuh + Sysmon alert
.venv/bin/python scripts/run_vertical_slice.py

# 5. Run 3-System + HESP Ablation benchmark & adversarial prompt-injection evaluation
.venv/bin/python scripts/evaluate_benchmark.py --limit 20

# 6. Start local FastAPI service & German SOC Analyst Dashboard
.venv/bin/uvicorn lokalsoc.api:app --host 127.0.0.1 --port 8080
```
