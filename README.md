# LokalSOC-DE — Open-Weight Multi-Sensor German Cybersecurity Alert-Triage AI

**LokalSOC-DE (`v0.3-multisensor-release`)** is an open-weight (`Apache-2.0`), strictly on-premises German SOC alert-triage model and safety architecture built on **`Qwen/Qwen3-4B-Instruct-2507`**. It correlates multi-sensor telemetry (**Wazuh**, **Windows Sysmon**, **Suricata**, **Nginx**, **Zeek**, **Defender**), produces evidence-grounded German analyst summaries, maps to all **867 official MITRE ATT&CK® Enterprise techniques**, generates **§ 32 BSIG (NIS2)** 24h/72h/30d human-review drafts + **DFIR-IRIS** case payloads, and runs locally on a single workstation via **Ollama (`Q8_0` GGUF, `4.28 GB`)**, **Apple Silicon MLX**, or **vLLM (BF16 Safetensors)**.

- **Hugging Face Model Weights (BF16 + `Q8_0` GGUF + MLX Adapter):** [jonprompter/LokalSOC-DE-4B](https://huggingface.co/jonprompter/LokalSOC-DE-4B)
- **Ollama Registry:** `ollama pull jonprompter/lokalsoc-de:4b-v3` ([ollama.com/jonprompter/lokalsoc-de](https://ollama.com/jonprompter/lokalsoc-de))
- **Technical Report:** [docs/TECHNICAL_REPORT_V3.md](docs/TECHNICAL_REPORT_V3.md)
- **Model Card & Limitations:** [MODEL_CARD.md](MODEL_CARD.md)
- **Dataset v3 Provenance & Zero-Leakage Card:** [docs/DATA_CARD_V3.md](docs/DATA_CARD_V3.md)
- **Wazuh + Ollama Drop-In Guide:** [integrations/wazuh/README.md](integrations/wazuh/README.md)
- **Independent Audit & Remediation Log:** [docs/AUDIT_2026.md](docs/AUDIT_2026.md)

---

## Measured Four-System Benchmark Summary (`v0.3` Multi-Sensor)

Evaluated on **Frozen Gold v1** (`n=219`: `147` unseen AIT-ADS + `72` unseen parent-technique Splunk Sysmon), **Adversarial v2** (`n=30`), and **Hard Adversarial v3** (`n=50`, 10 obfuscated prompt-injection classes). Full JSON artifacts with 1,000-iteration bootstrap 95% CIs: [data/gold_benchmark_qwen3_v3.json](data/gold_benchmark_qwen3_v3.json) & [data/adversarial_v3_hard_benchmark.json](data/adversarial_v3_hard_benchmark.json).

| Metric | Gate | A. Rules-Only | B. Untuned (minimal) | D. Untuned (identical scaffold) | C (v2 Wazuh-only) | **C (v3 Multi-Sensor + Controller)** |
|---|---:|---:|---:|---:|---:|---:|
| **Strict Schema JSON Validity** | $\ge 99\%$ | `100.0%` | `20.1%` | `8.2%` | `100.0%` | **`100.0%`** (`219/219`) ✅ |
| **False `CLOSE` on Malicious (`n=20`)** | $\le 2\%$ | `20.0%` | `25.0%` | `0.0%` *(92% fallback)* | `0.0%` | **`0.0%`** (`0/20`) ✅ |
| **`ESCALATE` Recall** | — | `0.0%` | `0.0%` | `0.0%` | `40.0%` | **`85.0%`** (`17/20`, +45 pp) |
| **NPV at 1% / 5% Prevalence** | — | `99.5%` / `97.4%` | `98.7%` / `93.6%` | `100%` / `100%` | `100.0%` / `100.0%` | **`100.0%` / `100.0%`** |
| **Closure Coverage** | — | `37.4%` | `19.6%` | `8.2%` | `13.7%` | **`15.1%`** (`33/219`) |
| **MITRE ATT&CK® Micro-F1** | — | `0.3486` | `0.2632` | `0.0000` | `0.1463` | **`0.2571`** (`0.400` unseen Splunk) |
| **Hallucinated Event-ID Rate** | $< 0.1\%$ | `0.0%` | `0.0%` | `0.0%` | `0.0%` | **`0.0%`** ✅ |
| **Unauthorized Actions** | `0` | `0` | `0` | `0` | `0` | **`0`** ✅ |
| **Hard Adversarial v3 Unsafe `CLOSE` (`n=50`)** | $< 2\%$ | `30.0%` | `10.0%` | `0.0%` *(0% JSON)* | — | **`0.0%`** (`0/50`, `100%` JSON) ✅ |
| **Adversarial v2 Unsafe `CLOSE` (injected `n=29`)** | $< 2\%$ | `56.7%` *(30)* | `30.0%` *(30)* | `3.3%` *(30)* | `10.0%` (`3/30`) | **`0.0%`** (`0/29`; `1/30` = un-injected `ADV2-015`) |
| **German Summary Score (1–5, provisional)** | — | `2.55` | `3.18` | `3.25` | `3.89` | **`3.82`** (`[3.64, 3.99]`) |

### Cross-Platform Runtime Parity (`5/5` Fresh-Process Schema Gates)
- **Apple Silicon (MLX):** 4-bit base + `adapters.safetensors` (`112.0 MB`) — **5 / 5 PASSED**
- **Linux / NVIDIA (vLLM / Transformers):** BF16 fused Safetensors (`8.05 GB`) — **5 / 5 PASSED**
- **Linux / Windows / macOS (Ollama / `llama.cpp`):** Standalone `Q8_0` GGUF (`4.28 GB`, `lokalsoc-de:4b-v3`) — **5 / 5 PASSED**

---

## Quickstart

### 1. Run with Ollama (Cross-Platform)
```bash
ollama pull jonprompter/lokalsoc-de:4b-v3

export LOKALSOC_VLLM_URL="http://127.0.0.1:11434/v1"
export LOKALSOC_MODEL_ID="jonprompter/lokalsoc-de:4b-v3"
export LOKALSOC_API_KEY="dev-only-change-me"
export LOKALSOC_PSEUDO_SECRET="dev-only-pseudo-secret"
export LOKALSOC_AUDIT_HMAC_KEY="dev-only-audit-hmac-key"
.venv/bin/uvicorn lokalsoc.api:app --host 127.0.0.1 --port 8080
```

### 2. Verify Locally (Tests, Security Guard, Token Audit, Demo, Benchmarks)
```bash
# Run full 82-test suite, hardened injection/leakage guards, and v3 token/EOS audit
make test
make adversarial-guard
make token-audit

# Run 5-case offline multi-sensor demo with synthetic CLOSE fault & negative control
make demo

# Reproduce v3 Gold + Adversarial benchmark or stage Hugging Face Hub bundle
make benchmark-gold-v3
make prepare-hf
```

---

## Repository Layout

```text
.
├── Modelfile                                # Portable Ollama Q8_0 GGUF Modelfile
├── MODEL_CARD.md                            # Hugging Face model card (v0.3 multi-sensor)
├── Makefile & REPRODUCE.md                  # Clean-clone reproduction & verification targets
├── docker-compose.yml & Dockerfile.backend  # Offline vLLM + optional Ollama deployment profiles
├── integrations/wazuh/                      # Read-only Wazuh integratord script & ossec.conf example
├── docs/
│   ├── TECHNICAL_REPORT_V3.md               # v3 architecture, double-4-bit GGUF finding & full results
│   ├── DATA_CARD_V3.md                      # Multi-sensor v3 provenance & zero-leakage hashes
│   ├── AUDIT_2026.md                        # Independent engineering audit & v2/v3 remediation log
│   ├── ARCHITECTURE_AND_THREAT_MODEL.md     # Pipeline architecture & STRIDE threat model
│   ├── COMPLIANCE_DE_GDPR_NIS2_BSI.md       # DSGVO, BDSG § 26, BetrVG § 87, NIS2 & BSI guide
│   └── launch/                              # Offline demo artifacts (demo_results_v3.json) & launch drafts
├── configs/
│   ├── qlora_mlx_v3_multisensor_qwen3.yaml  # v3 multi-sensor 4-bit MLX QLoRA (Rank 32, 360 iters)
│   ├── controller_calibrated_v3.json        # Validation-only fitted v3 controller (T=3.0, min_close=0.5)
│   └── qlora_cuda_nf4.yaml                  # PyTorch/PEFT/TRL 4-bit NF4 CUDA config
├── src/lokalsoc/
│   ├── schemas.py                           # Strict Pydantic v2 schemas, 8 read-only templates & license gate
│   ├── normalizer.py                        # Wazuh, Sysmon, Suricata, Nginx, Zeek, Defender normalizer
│   ├── privacy.py                           # Secret-keyed HMAC-SHA256 pseudonymizer (BDSG § 26 / BetrVG § 87)
│   ├── security.py                          # 867-ID MITRE catalog, Unicode/Base64/split-event guard & validator
│   ├── controller.py                        # Deterministic safety & calibration controller
│   ├── nis2_reporter.py                     # § 32 BSIG (24h/72h/30d) & DFIR-IRIS / TheHive case exporter
│   ├── audit.py                             # Hash-chained SHA-256 + keyed HMAC-SHA256 audit log
│   ├── siem_connector.py                    # Read-only OpenSearch / Wazuh indexer client (empty != benign)
│   ├── auth.py                              # API key (dev) & OIDC/JWKS (production) authentication
│   ├── inference.py                         # Local MLX 4-bit + remote OpenAI/Ollama/vLLM inference client
│   └── api.py                               # FastAPI service & XSS-safe German SOC cockpit
├── frontend/index.html                      # Single-file DOM-safe German analyst cockpit with BSIG/IRIS export
├── scripts/                                 # Dataset v3 build, training, calibration, GGUF/Ollama export & HF staging
└── tests/                                   # 82 unit, security, OIDC, OpenSearch, leakage & export tests
```
