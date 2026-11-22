# Hardware Engineering, Compute Budget & German MSSP Commercialization Roadmap

## 1. Local Development Hardware Baseline (Verified)

All local development, dataset normalization, license filtering, 4-bit MLX QLoRA adapter training, and live inference benchmarking run on the local engineering workstation:
- **Processor / GPU:** Apple M1 Pro (10-core CPU, **14-core Metal GPU**, Metal 4 support)
- **Memory:** **32 GB Unified Memory** (34,359,738,368 bytes)
- **Available Local Storage:** **167 GiB free NVMe SSD**
- **Cached Base Weights:** `mlx-community/Qwen2.5-7B-Instruct-4bit` (**4.2 GB** on disk, ~4.6 GB peak Metal GPU memory during 4-bit inference, ~7.8 GB peak during 4-bit LoRA fine-tuning with rank 32, batch size 1–2, gradient accumulation 4).

---

## 2. Storage, Memory & Compute Cost Breakdown

### 2.1 Storage Requirements
| Artifact Category | Disk Footprint | Retention / Location |
|---|---|---|
| Raw Public Datasets (AIT-ADS, CAM-LDS, Splunk Attack Data, SigmaHQ, ATT&CK STIX) | ~28 GB compressed / ~85 GB extracted | External encrypted SSD or object storage |
| Normalized & Pseudonymized Training Corpus (45,000 JSONL investigation examples + DPO pairs) | ~1.4 GB | Local NVMe (`data/processed/`) |
| Base Checkpoints (`Qwen2.5-7B-Instruct` FP16 + 4-bit NF4/MLX) | 15.2 GB (BF16) + 4.2 GB (4-bit) = 19.4 GB | Local HuggingFace Hub cache |
| LoRA Adapter Checkpoints (Rank 32 / Rank 64 + Optimizer States per run) | ~160 MB – 320 MB per saved adapter (~1.2 GB with optimizer states) | `checkpoints/` |
| Local Versioned RAG Index & PostgreSQL/SQLite Hash-Chained Audit DB (1 year SME volume) | ~8 GB – 15 GB | On-premises encrypted volume |
| **Total Active Project Footprint on MacBook Pro** | **< 35 GB** (well within 167 GiB available) | Local NVMe |

### 2.2 GPU Memory & Training Time (45,000 Examples, Average 1,536 Tokens/Example)

| Compute Tier | GPU / VRAM | Precision & Rank | Throughput (tokens/s) | Time per Epoch (45k ex.) | 2-Epoch SFT Run | Hourly Rate (€) | Cost per Run (€) |
|---|---|---|---|---|---|---|---|
| **Local Dev / Pilot Iteration** | Apple M1 Pro (14c GPU, 32 GB RAM) | 4-bit MLX QLoRA (Rank 32, seq 1536) | ~320 tok/s | ~60 hrs (full 45k) / **~3 mins (pilot slice)** | Used for rapid vertical slice & adapter verification | €0.00 (Owned) | **€0.00** |
| **Budget Cloud GPU (Single)** | 1× NVIDIA RTX 4090 / L4 (24 GB VRAM) | 4-bit NF4 QLoRA + FlashAttention-2 (Rank 32, grad_ckpt) | ~2,900 tok/s | ~6.6 hours | ~13.2 hours | €0.65 / hr (EU cloud: Hetzner/RunPod EU) | **€8.58** |
| **Production Cloud GPU (Single)** | 1× NVIDIA A100-SXM4 (80 GB VRAM) | 4-bit NF4 QLoRA (Rank 64, batch 16) | ~7,800 tok/s | ~2.45 hours | ~4.9 hours | €1.85 / hr (EU sovereign cloud) | **€9.07** |
| **Fast Node (H100)** | 1× NVIDIA H100 (80 GB VRAM) | 4-bit NF4 QLoRA (Rank 64) | ~15,500 tok/s | ~1.25 hours | ~2.5 hours | €3.10 / hr | **€7.75** |

*Peak VRAM consumption during 4-bit NF4 QLoRA training (`Qwen2.5-7B-Instruct`, sequence length 2048, micro-batch size 2, gradient checkpointing enabled, Paged AdamW 8-bit):*
- Base 4-bit NF4 weights: **4.4 GB**
- LoRA adapters (Rank 32 on `q_proj, k_proj, v_proj, o_proj, gate_proj, up_proj, down_proj` = ~80.7M trainable params, 1.06% of 7.6B): **0.32 GB** (BF16) + **0.65 GB** (8-bit Adam states)
- Activations + KV Cache (with gradient checkpointing, seq 2048): **8.8 GB**
- CUDA/PyTorch allocator overhead: **2.2 GB**
- **Total Peak Training VRAM:** **~16.4 GB** (fits comfortably inside a single **24 GB VRAM** GPU such as RTX 4090, RTX A5000, or NVIDIA L4).

### 2.3 Full Experiment Budget Separation

We strictly separate **GPU training compute costs** from **dataset annotation, security evaluation, and on-premises deployment costs**:

| Cost Category | Scope & Deliverables | Estimated Cost (€) |
|---|---|---|
| **1. Raw Compute — Dataset Processing** | Parsing, normalizing, deduplicating, and pseudonymizing 45k examples (runs locally on M1 Pro 32 GB) | **€0.00** (Local Apple Silicon) |
| **2. Raw Compute — Full Training Campaign** | 12 × SFT hyperparameter sweeps (Rank 32 vs 64, LR, epochs) + 4 × DPO preference runs + 4 × Quantization/Calibration runs (~180 A100-eq GPU hours on EU cloud) | **€280 – €360** |
| **3. Expert SOC Analyst Annotation & Review** | Senior German Tier-3 SOC analyst review of 2,500 gold test/validation examples, 3,000 DPO preference pairs, and German terminology verification (~160 hours @ €95/hr internal/contract rate) | **€15,200** |
| **4. Engineering & Security Red-Teaming** | Pipeline implementation, Wazuh/Sysmon integration, prompt-injection adversarial red-teaming, and BSI/NIS2 RAG curation | **€24,000 – €32,000** (1 FTE across 12–16 weeks) |
| **5. On-Premises SME / MSSP Inference Appliance** | 1U Server / Workstation with 1× NVIDIA L4 (24 GB) or RTX 4000 Ada (20 GB) or Mac Studio M2/M4 Max (32–64 GB), 64 GB ECC RAM, 2 TB NVMe RAID-1 | **€3,200 – €4,800** (One-time CapEx) or **€180/month** (Hetzner Dedicated GPU Germany) |

---

## 3. Quantized Inference Throughput & Latency Sizing

| Deployment Target | Engine & Quantization | Throughput (Tok/s) | Mean Alert Triage Latency (~240 output tokens) | Max Daily Alert Capacity (Single GPU, 50% duty cycle) |
|---|---|---|---|---|
| **Apple M1 Pro (32 GB RAM)** | `mlx-lm` 4-bit (`Qwen2.5-7B-Instruct-4bit` + LoRA) | **28 – 36 tok/s** | **6.8 – 8.5 sec / alert** | **~5,000 – 6,300 alerts / day** |
| **NVIDIA L4 (24 GB VRAM)** | `vLLM` AWQ / GPTQ 4-bit + Outlines guided JSON | **75 – 95 tok/s** (single stream) / **380 tok/s** (batched) | **2.6 – 3.2 sec / alert** | **> 25,000 alerts / day** |
| **NVIDIA RTX 4090 (24 GB VRAM)** | `vLLM` 4-bit + Constrained JSON | **115 – 135 tok/s** (single stream) | **1.8 – 2.1 sec / alert** | **> 40,000 alerts / day** |

*German SME Reality Check:* A typical German SME (*Mittelstand*, 250–1,500 employees) generates 150–1,200 raw SIEM alerts/day after basic threshold deduplication. Even a single local Apple Silicon appliance or single 24 GB GPU processes this volume with **<10% average utilization** and **zero external API cost**.

---

## 4. 16-Week Implementation Roadmap & German MSSP Go-To-Market

### 4.1 16-Week Engineering Schedule
- **Weeks 1–3 (Phase 1 — Foundations):** Architecture, threat model, Pydantic schemas, license gatekeeper, multi-source normalizer, pseudonymizer, and baseline rules engine. *(Implemented & verified in this repository)*
- **Weeks 4–6 (Phase 2 — Dataset Engineering):** Full ingestion of `AIT-ADS`, `CAM-LDS`, `Splunk Attack Data`, `SigmaHQ` (DRL 1.1 attributed), and isolated Wazuh/Sysmon cyber-range runs; German analyst summary validation and DPO pair curation.
- **Weeks 7–9 (Phase 3 — Baseline & QLoRA Training):** Untuned `Qwen2.5-7B-Instruct` benchmark, Stage 2 QLoRA SFT sweeps (Rank 32 vs Rank 64), Stage 3 DPO preference tuning, and empirical temperature calibration.
- **Weeks 10–11 (Phase 4 — Security & SIEM Integration):** Read-only Wazuh API connector, closed query templates (`AUTH_HISTORY_V1`..`ASSET_CRITICALITY_V1`), canary prompt-injection containment, and SHA-256 hash-chained audit database.
- **Weeks 12–13 (Phase 5 — Benchmarking & Adversarial Red-Teaming):** Held-out evaluation against all 9 production targets, ALERT-BENCH/HESP ablation study, and 500-case prompt-injection stress suite.
- **Weeks 14–16 (Phase 6 — Shadow-Mode Pilot & MSSP Packaging):** German analyst dashboard deployment in shadow mode (*Parallelbetrieb ohne automatisches Schließen*) with two pilot German SME/municipal SOC teams.

### 4.2 Commercialization via German MSSPs (*Systemhäuser & Regionale SOC-Anbieter*)
1. **Target Channel Partners:** Mid-sized German IT *Systemhäuser* and regional MSSPs managing Wazuh, Elastic Defend, or Microsoft Defender for 20–150 *Mittelstand* and municipal (*Kommunale IT-Dienstleister*) clients subject to **NIS2UmsuCG** and **BSI IT-Grundschutz**.
2. **Value Proposition:**
   - **100% On-Premises / Sovereign German Data Residency:** Zero telemetry leaves the customer's or MSSP's German data center (solves US Cloud Act and DSGVO Art. 28/44 objections).
   - **Pre-Packaged Betriebsrat & DSB Kit:** Ships with a template *Betriebsvereinbarung*, *Datenschutz-Folgenabschätzung (DSFA)* technical annex, and closed read-only query whitelist.
   - **Measurable Tier-1 Triage Acceleration:** Pre-correlates multi-sensor evidence, drafts structured German handoffs, and flags missing evidence before the human analyst opens the ticket.
