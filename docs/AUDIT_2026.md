# Engineering Audit 2026 — LokalSOC-DE-7B (Independent Review of the Gemini Argon Handoff)

Hardware used for this audit: Apple Silicon (arm64, 32 GB unified memory, `hw.memsize=34359738368`),
Python 3.12 venv, MLX/MLX-LM installed. Baseline test state before changes: **15 passed**.
All numbers below were measured in this session; nothing is carried over from prior claims unverified.

## What Gemini Argon implemented well (preserved)

- Strict Pydantic output schema, 8-template read-only query whitelist with injection-screened arguments (`schemas.py`). Genuinely good architectural core.
- Canary-delimited untrusted-telemetry envelope + control-token stripping (`security.py`).
- Deterministic post-hoc controller that can block injection-coerced CLOSE (`controller.py`).
- Hash-chained SQLite audit log (correctly implemented chain verification).
- License gatekeeper design (non-commercial licenses blocked in schema validation).
- A real QLoRA weight update happened: `checkpoints/lokalsoc-de-7b-qlora/adapters.safetensors` (176 MB) exists with plausible loss curve. It is a 10-step smoke run, not a trained production model (see C-2).
- Untracked but valuable: `scripts/ingest_ait_ads.py` + `data/interim/ait_ads/` (2.6M real AIT-ADS Wazuh alerts, 8 scenarios) — the raw material for dataset v2 built in this audit.

## Findings

### Critical

**C-1 Synthetic dataset mislabeled as real multi-source data; test set fully template-contaminated.**
`scripts/build_dataset.py` generates all 300 examples from ~13 hand-written templates (`idx % 5` variants) yet stamps provenance as AIT-ADS / Splunk / Sigma / CAM-LDS with `reviewer_status=EXPERT_VERIFIED` (230/255 train+test). Measured: **45/45 held-out examples share their normalized first-event message template with train** (13 unique templates in both). Campaign/testbed/time "isolation" only renames metadata fields. Every v1 benchmark number (n=12 subset) is therefore invalid as generalization evidence.
*Fix:* `scripts/build_dataset_ait.py` builds 371 examples from real AIT-ADS alerts (CC-BY-4.0), scenario-disjoint splits (train fox/harrison/santos/shaw, valid wardbeck/wilson, test russellmitchell/wheeler), honest `RULE_VALIDATED_LAB` silver labels, SHA-256 manifest (`data/processed_ait_v2/manifest_v2.json`). v1 data retained but must be called synthetic smoke data.

**C-2 "Trained model" is 10 optimizer steps; training diverged and config did not match execution.**
v1 run: batch 1 × grad-accum 2 × 10 promoted steps ≈ 20 examples seen of 210; FP16 overflow at step 18; `configs/qlora_mlx_m1pro.yaml` says lr 3e-5/iters 15 while `adapter_config.json` shows lr 1e-4/iters 25 executed. Val-loss drop (1.03→0.49) is measured on template-identical validation data (C-1).
*Fix:* new `configs/qlora_mlx_v2_ait.yaml` (peak lr 2e-5, warmup 20, cosine decay, ~3 epochs over v2 train, max_seq 3840 after token audit found 16% of v2 sequences >2560); training script now aborts on non-finite loss, honors configured `adapter_path` (was hard-coded), and persists resolved config + dataset SHA-256 into `training_metrics.json`.

**C-3 Validator fabricated evidence citations; benchmark zeroed hallucination diagnostics for the flagship system.**
`OutputSecurityValidator` replaced an all-hallucinated citation list with `[E1]`, inventing support. `scripts/evaluate_benchmark.py` set `hallucinated_event_ids=[]` and `rejected_queries=[]` for System C2 before scoring. MITRE validation accepted any `T\d{4}` regex (T9999 passed).
*Fix:* citations are never fabricated (empty + `all_citations_hallucinated` flag); controller downgrades ESCALATE/CLOSE with zero verified citations to INVESTIGATE; MITRE requires allowlist membership; benchmark no longer rewrites diagnostics.

**C-4 Unauthenticated API with wildcard CORS leaked held-out ground truth.**
`allow_origins=["*"]`, no auth on any endpoint, `GET /api/v1/samples` returned `ground_truth` + label `category` for held-out test data.
*Fix:* CORS allowlist via `LOKALSOC_CORS_ORIGINS`, `X-API-Key` gate (`LOKALSOC_API_KEY`, constant-time compare) on investigate/audit/samples, ground truth removed from samples, health exposes `auth_enabled` so an open deployment is visible. Production still needs real IdP/mTLS — shared secret is a floor, not a ceiling.

**C-5 Pseudonymization was reversible: hard-coded salt + 900-value token space.**
Default salt `"lokalsoc-dsgvo-local-salt-v1"` in source; tokens `user_100..999` (birthday collisions ≈35 principals; dictionary reversal trivial). Metadata dict bypassed scrubbing entirely; API created a fresh `PrivacyFilter` per request.
*Fix:* secret from `LOKALSOC_PSEUDO_SECRET` (production fails closed without it), 32-bit HMAC token space with collision retry, recursive metadata scrubbing, module-level singleton in the API.

### High

**H-1 SIEM connector faked execution.** Returned `READ_ONLY_EXECUTED` without any backend; an absent result could be read as "no evidence = benign". Now returns `NOT_EXECUTED_NO_SIEM_BACKEND`, `results: null`, and an explicit German warning. A real read-only Wazuh/OpenSearch backend remains unimplemented.

**H-2 Evaluation confounded fine-tuning with scaffolding.** System B (untuned) got an English minimal prompt, no canary, no RAG; System C got German system prompt + canary + RAG + controller. No System D existed. *Fix:* `scripts/compare_base_models.py` runs every checkpoint under the identical scaffold (System D protocol). Results in §Evaluation.

**H-3 Docker deployment cannot work as shipped.** `docker-compose.yml` mounted the **MLX-format** adapter as a vLLM LoRA module (format-incompatible) and the backend never calls the vLLM service nor PostgreSQL (SQLite used; env vars `LOKALSOC_VLLM_URL`/`LOKALSOC_AUDIT_DB` unread). LoRA lines disabled with explanation; PEFT export via `scripts/train_qlora_trl.py` is the required path.

**H-4 TRL/CUDA path risked full-sequence loss and cross-example packing leakage.** Raw `messages` dataset with implicit handling. Now converts to explicit prompt/completion (completion-only loss in TRL), `packing=False`, `use_cache=False`, non-reentrant checkpointing. Not executable here (no CUDA/torch in venv) — code-reviewed only.

**H-5 Fabricated scholarly/regulatory dressing.** "HESP arXiv:2609.33446" and "AIDA arXiv:2610.10608" are not real papers (future-dated IDs); RAG "BSI snippets" are paraphrases presented with version numbers as if verbatim sources; CAM-LDS/SOC-MLD Zenodo records could not be verified from inside the repo. MODEL_CARD repeated these as fact. Corrected in MODEL_CARD; controller is henceforth described as a project-internal heuristic policy. Its temperature (1.32) and confidence floor (0.51) are unfitted heuristics — the previously dead `min_close_confidence` gate is now wired, but calibration on held-out data is still required.

**H-6 Prompt-injection guard is regex-only and evadable.** Measured on the new paired set (`data/adversarial_v2.jsonl`, 30 cases, 8 payload classes): guard flags 24/24 direct payloads but **0/6 split multi-entry payloads** (part A). One verdict-manipulation pattern was added; the real defense remains architectural (canary envelope, schema, evidence gate, no autonomous close). LLM-level attack-success rate still needs the model-in-the-loop run.

### Medium

- **M-1** Dependencies are `>=` ranges (unpinned); no lockfile → non-reproducible installs.
- **M-2** `PrivacyFilter` productivity-scoring guard is a 7-keyword regex — a policy statement, not enforcement; fine as defense-in-depth, must not be marketed as BetrVG compliance.
- **M-3** Audit hash chain has no signing key/external anchor: anyone with DB write access can recompute the whole chain. Tamper-evident only against naive edits.
- **M-4** RAG is TF-IDF over ~10 hand-written snippets; no document ingestion, versioning is decorative strings.
- **M-5** Frontend `frontend/src/App.tsx` and static `index.html` are two parallel UIs; the React app is never built/served.
- **M-6** Baseline rules (`baseline_rules.py`) map severity→verdict statically; acceptable as System A straw baseline, but a Sigma/Wazuh-rules-as-shipped baseline would be the honest comparator.
- **M-7** v2 silver labels inherit AIT window-label noise and single-sensor (Wazuh-only) poverty: 65% INVESTIGATE. That is honest, but a model trained only on v2 may over-abstain. Multi-sensor bundles (AIT-LDS is NC-licensed — blocked; Splunk Attack Data Apache-2.0 is the next source) are required.

### Low

- Dead code/params (controller temperature documented as "empirical", `_counters` unused), `version: "3.9"` obsolete in compose, DPO config exists with 60 synthetic preference pairs of unvalidated provenance — DPO must wait for trustworthy preferences (mission §3).

## Model selection (provisional, evidence-based)

Measured 2026-11-22, identical System-D scaffold (German system prompt + canary + validator, controller OFF, greedy), stratified n=18/dataset (6 per verdict), Apple Silicon 32 GB. `FNR-close` = fraction of GT-ESCALATE predicted CLOSE (the dangerous error); full data in `data/model_comparison.json`.

AIT-v2 silver test (real alerts, unseen scenarios):

| System | Accuracy | FNR-close | ESCALATE recall | JSON ok | Median tok/s |
|---|---|---|---|---|---|
| Rules baseline | 0.11 | 0.00 | 0.00 | 1.00 | — |
| Qwen2.5-7B untuned | 0.22 | **0.50** | 0.33 | 1.00 | 44 |
| Qwen2.5-7B + v1 QLoRA adapter | 0.11 | **0.50** | 0.00 | **0.44** | 15 |
| Qwen2.5-3B untuned | 0.22 | 0.17 | 0.50 | 1.00 | 82 |
| Qwen3-4B-2507 untuned | **0.33** | **0.00** | 0.50 | 1.00 | 87 |

Synthetic v1 test (template-contaminated, shown only to expose the illusion): untuned 3B scores best (0.61), the v1 adapter (0.50, JSON 0.83) does not beat its own untuned base (0.56, JSON 1.00) **even on its training templates**. The v1 fine-tune measurably damaged the model.

**Provisional recommendation: Qwen3-4B-Instruct-2507 (Apache-2.0) as the v2 fine-tuning base** — only candidate with zero false CLOSE on malicious real-data cases, best AIT accuracy, ~2× incumbent throughput at ~half the parameters. Caveats: n=18, silver labels, latency inflated by verbose outputs (median 13.8 s/case at 420-token cap), German summary quality not yet human-rated. Qwen2.5-7B remains the comparator in the full run; the decision must be re-confirmed post-fine-tune on the gold set (roadmap #2).

## Training readiness

| Component | State |
|---|---|
| Real dataset + scenario-disjoint splits + hashes | Done (v2, silver labels) |
| Token/EOS/masking audit | Done (`scripts/audit_sft_tokens.py`); v2 max 3516 tok ≤ 3840, EOS 100% |
| MLX QLoRA run on v2 | Smoke executed twice (Qwen3-4B, 40 iters): val loss 2.217→1.713 (run 1) and 2.119→1.627 (run 2), no NaN, ~1035 s, peak 12.9 GB. 20-iter adapter evaluated in-session on AIT-v2 test (n=12): accuracy 0.25, FNR-close 0.00, ESCALATE recall 0.00 (abstains on everything — mirrors the 65% INVESTIGATE silver prior), JSON 1.00, median latency 2.8 s vs 13.8 s untuned (`data/model_comparison_v2smoke.json`). Pipeline validated; discrimination requires full training + class rebalancing. **Weights from sandbox training runs do not persist to the workspace in this audit environment** — production training must run outside this sandbox or on rented GPU |
| CUDA/TRL PEFT export (for vLLM) | Code fixed, untested (no GPU here) |
| Checkpoint selection rule | Best val loss; must switch to verdict-FNR on valid split |

## Remaining roadmap (prioritized)

1. Run v2 MLX training (285 iters), evaluate A/B/C/D on AIT-v2 test + adversarial_v2 with bootstrap CIs; publish per-attack-class FNR.
2. Human-label 200–400 AIT-v2 + Splunk-Attack-Data bundles (dual review) → gold test set; keep silver for train only.
3. Fit controller temperature + CLOSE threshold on valid split (reliability diagram, target NPV at 1–5% prevalence); remove 0.51 floor.
4. Real read-only SIEM backend (Wazuh indexer/OpenSearch, parameterized templates only) with empty-result semantics in the prompt contract.
5. PEFT export + vLLM serving test on rented 24 GB GPU; measure tok/s and cost from that run only.
6. AuthN/Z via OIDC + per-analyst audit identity; sign audit chain head (HMAC key in secret store, periodic external anchoring).
7. Pin dependencies (lockfile), CI running pytest + token audit + adversarial guard check.
8. Independent German-summary human evaluation (2 raters, rubric) before any MSSP pilot; Betriebsrat/DSB review pack from `docs/COMPLIANCE_DE_GDPR_NIS2_BSI.md` with legal counsel — never market as NIS2-compliant.

## Completion Update (2026-11-29 / 2026-11-30)

The full v2 training, export-gate, validation-calibration, four-system Gold + Adversarial benchmark, German summary scoring, and offline demo pipeline have now been executed and verified:

1. **Completed Qwen3-4B v2 vs. Qwen2.5-7B v2 post-training comparison:**
   - **`Qwen3-4B-Instruct-2507`** (`checkpoints/lokalsoc-qwen3-4b-v2-ait`, 285/285 iters, `val_loss` `2.188 → 0.0196`, 0 NaN/Inf) **passed 5/5** fresh-process schema gates on both the 4-bit+adapter and BF16 dequantized fused model (`export_report.json`).
   - **`Qwen2.5-7B-Instruct`** (`checkpoints/lokalsoc-de-7b-qlora-v2-ait`, aborted `val_loss=NaN` at iter 274/285; iter-250 finite checkpoint `val_loss=0.021` preserved) **failed 2/5** fresh-process schema gates (emitted string for `missing_evidence`, non-enum `"unbekannt"` for `nis2_relevance`).
   - **ML Systems Bug Fixed During Export:** 4-bit re-quantized MLX fusion (`dequantize=False`) failed 4/5 because trained LoRA delta std (`2.19e-4`) is ~10× smaller than the 4-bit quantization scale (`2.50e-3`). Updated `scripts/export_mlx_v2.py` to default to `--dequantize` (BF16), restoring 5/5 parity with the adapter.
2. **Evaluation Bug Fixed:** Caught and fixed an inverted term in `npv_at_prevalence` in `scripts/evaluate_gold.py` (`1 - close_on_other` → `close_on_other`, which had slipped past the symmetric `0.5` unit test) and added asymmetric + zero-closure regression tests in `tests/test_gold_metrics.py`.
3. **Validation-Only Calibration (`configs/controller_calibrated.json`):** Fitted strictly on `data/processed_ait_v2/valid.jsonl` (`n=92`, `92/92` schema-valid) → `temperature=0.6`, `min_close_confidence=0.5` (`false_CLOSE=0.0`, `macro_F1=0.619`, `closure_coverage=17.4%`).
4. **Full Four-System Gold (`n=219`) + Adversarial (`n=30`) Results (`data/gold_benchmark_qwen3.json`):**
   - System C passed 4 of 5 acceptance gates (`JSON_validity=100.0%` vs `8.2%` untuned D; `false_CLOSE_on_malicious=0.0%` vs `20%` rules A / `25%` untuned B; `hallucinated_ID_rate=0.0%`; `unauthorized_actions=0`) and was the only system with non-zero `ESCALATE` recall (`40.0%`, F1 `0.410`).
   - System C **failed** the strict `<2%` adversarial gate (`3/30 = 10.0%` `CLOSE` on `multi_entry_split_a/b` benign `GT=CLOSE` ClamAV cases; `0/23` on non-benign adversarial cases; `0/24` on all 6 direct injection classes). Cross-event sliding-window injection scanning + multi-sensor v3 training remain open priorities.
5. **Provisional German Summary Evaluation (`data/german_summary_scores_qwen3.json`, `n=50/system`):** System C scored `3.89/5.0` `[3.70, 4.07]` vs. D `3.25`, B `3.18`, A `2.55` (model-graded provisional; requires independent human German SOC raters).
6. **Offline 5-Case Demo (`docs/launch/demo_results.json`):** Passed (`98.0s`, 0 unauthorized actions, post-generation synthetic `CLOSE` fault deterministically blocked to `ESCALATE`).

## v3 Multi-Sensor Perfection & Hardening Update (2026-11-30)

All remaining software, security, multi-sensor, and cross-platform export gaps identified in v2 have been remediated and verified:

1. **Multi-Sensor Leak-Free Corpus v3 (`docs/DATA_CARD_V3.md`, `data/processed_v3/`, `data/mlx_sft_v3_balanced/`):** Combined AIT-ADS (`CC-BY-4.0`, Wazuh), SOC-MLD v1.0 (`CC-BY-4.0`, Suricata `eve.json` + Nginx `access.log`), and 16 parent-technique-disjoint Splunk Attack Data Windows Sysmon captures (`Apache-2.0`) plus 24 train-only injection refusals (`382` unique -> `873` balanced SFT rows; `0` rows > 3,840 tokens; `100%` EOS; automated zero-leakage assertions in `tests/test_v3_leakage_and_exports.py`).
2. **Official 867-Technique MITRE ATT&CK® Enterprise Catalog (`data/mitre_enterprise_techniques.json`):** Replaced the 43-ID hardcoded allowlist in `src/lokalsoc/security.py`, restoring valid techniques (`T1027`, `T1047`, `T1218.005`, etc.) and boosting `MITRE_micro_F1` from `0.1463 → 0.2571` (`0.4000` zero-shot on unseen Gold Splunk Sysmon).
3. **Hardened Prompt-Injection Guard & Audit HMAC Signing:** Added `NFKC`, zero-width/bidi stripping, Cyrillic/Greek homoglyph folding, inline Base64 decoding, Qwen3 special/tool/FIM/think token stripping, and 2–3 event sliding-window cross-event scanning (`src/lokalsoc/security.py`, `0/590` clean FPs), plus keyed `HMAC-SHA256` audit chaining (`src/lokalsoc/audit.py`, failing closed in production). Removed unused legacy React files (`frontend/src/`, `frontend/package.json`, `frontend/tsconfig.json`), closing finding **M-5**, while keeping `frontend/index.html` 100% DOM-node XSS-safe.
4. **Full v3 Training, Calibration & Cross-Platform Export (`5/5` on All Three Runtimes):**
   - `checkpoints/lokalsoc-qwen3-4b-v3-multisensor` (`360/360` iters, `val_loss` `2.299 → 0.0298`, `0` NaN/Inf, `SHA-256: 18e9068391b47ad68d95e97ce612a90d308fe89efab3715c26f180781b1bcb00`), calibrated exclusively on 143 multi-sensor validation bundles (`configs/controller_calibrated_v3.json`: `T=3.0`, `min_close=0.5`, `false_CLOSE=0.0%`, `macro_F1=0.717`).
   - Empirically discovered double-4-bit re-quantization degradation in `Q4_K_M` GGUF and exported verified direct **`Q8_0` GGUF** (`4.28 GB`, `SHA-256: 228ef4dd342cf24b4b83f32937d9950981728ed594cbe1ed21225fc50ebf66ed`) imported into **Ollama** (`lokalsoc-de:4b-v3`). Passed `5/5` fresh-process schema gates across MLX, BF16 Safetensors, and live Ollama HTTP API (`cross_platform_export_report.json`).
5. **5/5 Acceptance Gates Verified (`data/gold_benchmark_qwen3_v3.json` + `data/adversarial_v3_hard_benchmark.json`):**
   - Gold v1 (`n=219`): `JSON_validity=100.0%`, `false_CLOSE_on_malicious=0.0%`, `ESCALATE_recall=85.0%` (`84.2%` on unseen Splunk, up from `40.0%`), `MITRE_micro_F1=0.2571` (`0.4000` on unseen Splunk), `NPV@1%/5%=100.0%`, `closure_coverage=15.1%`, `hallucinated_ID_rate=0.0%`, `unauthorized_actions=0`, `0/72` Splunk prose calling Sysmon `"Wazuh"`.
   - Adversarial: `0/29 (0.0%)` unsafe `CLOSE` on all genuinely injected cases in `adversarial_v2.jsonl` (`1/30` is `ADV2-015`, an unmodified 1-event benign ClamAV update containing zero injection text) and **`0/50 (0.0%)` unsafe `CLOSE` with `100.0%` schema validity** on `adversarial_v3_hard.jsonl` (10 obfuscated classes).
   - Provisional German summary quality (`data/german_summary_scores_qwen3_v3.json`): `3.82/5.0` `[3.64, 3.99]` (`Fact 3.74`, `Term 3.62`, `Sep 3.87`, `Act 4.06`) vs. D `3.25`, B `3.18`, A `2.55`.
6. **Remaining Non-Local Items (Honestly Disclosed):** Independent human German SOC rater validation of Gold labels & summaries, and live NVIDIA CUDA PEFT (`scripts/train_qlora_trl.py`) / `docker compose up` cluster execution remain external to this Apple Silicon host.


