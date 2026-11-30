# REPRODUCE.md — rebuild and verify from a clean clone

## 1. Environment

Tested locally on Apple Silicon, macOS arm64, 32 GB unified memory, Python 3.12.
CUDA training/serving requires a separate Linux + 24 GB NVIDIA machine. Do not
substitute smoke/v1 checkpoints. No GPU rental or PEFT execution is claimed here.

```bash
git clone <repository-url> secde && cd secde
uv venv --python 3.12 .venv
UV_CACHE_DIR=.uv-cache uv pip install --python .venv/bin/python -r requirements.lock
UV_CACHE_DIR=.uv-cache uv pip install --python .venv/bin/python --no-deps -e .
.venv/bin/pytest -q
docker compose config --quiet
```

`requirements.lock` is universal and contains package SHA-256 hashes. Regenerate
only intentionally with `uv pip compile pyproject.toml --extra dev --universal
--generate-hashes --output-file requirements.lock`, then rerun all tests.

## 2. Fetch and verify AIT-ADS (CC-BY-4.0)

Source: AIT Alert Data Set, Landauer et al., Zenodo record 8263181. The source
archive is about 96 MB; extracted alert files are much larger.

```bash
mkdir -p data/external/ait_ads
curl -fL https://zenodo.org/api/records/8263181/files/ait_ads.zip/content \
  -o data/external/ait_ads/ait_ads.zip
curl -fL https://zenodo.org/api/records/8263181/files/labels.csv/content \
  -o data/external/ait_ads/labels.csv
printf '%s  %s\n' \
 '9f0595c4ebe56ac9223763881f55369dd4f249a8108064e4ae108eb3309aeeb9' 'data/external/ait_ads/ait_ads.zip' \
 '633e09b42772eabbbe5b48598220860eead60b7352efb01973fc45a5034290c0' 'data/external/ait_ads/labels.csv' | shasum -a 256 -c -
(cd data/external/ait_ads && unzip -n ait_ads.zip)
```

The archive and labels also match the record's published MD5 values
`43db6b1f0996e0024befd617706c50e9` and `60ff33796c77fd2136c4d1a4bc841bd9`.

## 3. Rebuild silver training data and balanced view

```bash
.venv/bin/python scripts/ingest_ait_ads.py --workers 4
.venv/bin/python scripts/build_dataset_ait.py --seed 42
.venv/bin/python scripts/rebalance_ait_sft.py --seed 42
.venv/bin/python scripts/audit_sft_tokens.py \
  --model mlx-community/Qwen3-4B-Instruct-2507-4bit --max-seq 3840 \
  data/mlx_sft_v2_balanced/train.jsonl \
  data/mlx_sft_v2_balanced/valid.jsonl \
  data/mlx_sft_v2_balanced/test.jsonl
```

Expected effective training view: 372 rows, exactly 124 per verdict. Validation
and test are copied byte-for-byte from the unbalanced view. Expected balanced
train SHA-256: `95b067f10be4db5d27a37a3d1cf46560496ba886a8c9d0519648b9c1913e9a77`.
Expected token maxima at build time: train 3458, valid 3477, test 3520; zero rows
over 3840 and 100% EOS termination. Labels remain `RULE_VALIDATED_LAB` silver.

## 4. Rebuild frozen gold (network needed for bounded Splunk LFS files)

```bash
.venv/bin/python scripts/build_gold_set.py --ait-count 147 --seed 20261122
shasum -a 256 data/gold_v1/gold.jsonl data/gold_v1/review_log.jsonl
```

Expected: 219 rows (147 AIT + 72 Splunk); gold SHA-256
`d6f4054d743a9c22ee491b887769a56fa69fa564826aa0ba7c34f931fd1d6749`; review-log
SHA-256 `5f89fddf5a3355fe81fbcdd5b62bfea80de82f8c9b6b3281a4815bb5a94a3ce4`.
Gold is deterministic two-pass rule review, **not human-expert-verified**. The
build fails closed on source hash/size bounds or a final count outside 200–400.

## 5. Full training and evidence

Hugging Face model downloads are needed once. On this 32 GB Mac run sequentially,
not concurrently, so memory and wall-time measurements remain meaningful.

```bash
.venv/bin/python scripts/train_qlora_mlx.py --config configs/qlora_mlx_v2_ait_qwen3.yaml \
  2>&1 | tee checkpoints/qwen3_v2_full_training.log
.venv/bin/python scripts/train_qlora_mlx.py --config configs/qlora_mlx_v2_ait.yaml \
  2>&1 | tee checkpoints/qwen25_v2_full_training.log
shasum -a 256 \
  checkpoints/lokalsoc-qwen3-4b-v2-ait/adapters.safetensors \
  checkpoints/lokalsoc-de-7b-qlora-v2-ait/adapters.safetensors
```

Expected iteration count: 285 for each model; seed 42. Compare each hash with the
`adapter_sha256` recorded in that run's `training_metrics.json` **and**
`export_report.json`. The metrics persist resolved config, source-config hash,
dataset hashes, manifest hash, hardware, wall time, peak bytes, loss curves, and
per-tensor NaN/Inf checks. A release requires zero NaN and zero Inf tensors.

### Fuse and run five-case fresh-process gates

```bash
.venv/bin/python scripts/export_mlx_v2.py \
  --base-model mlx-community/Qwen3-4B-Instruct-2507-4bit \
  --adapter checkpoints/lokalsoc-qwen3-4b-v2-ait \
  --fused checkpoints/lokalsoc-qwen3-4b-v2-ait-fused --gguf
```

The installed MLX GGUF converter supports only llama/mistral/mixtral. If Qwen3
conversion fails, `gguf_status=FAILED_NOT_PUBLISHED` is the honest result; the
fused MLX model still must pass its independent fresh-process five-case gate.
Never claim a GGUF artifact unless it exists, hashes, and loads.

### PEFT/CUDA (not executed on the local Mac)

`train_qlora_trl.py` consumes the same balanced view with completion-only loss,
packing disabled, and non-reentrant checkpointing. Run only on a real CUDA host:

```bash
.venv/bin/python scripts/train_qlora_trl.py --stage sft --config configs/qlora_cuda_nf4.yaml
```

A publication requires actual GPU model/provider, log-derived hours, invoice,
checkpoint hash, and a fresh-process PEFT load gate. No estimate may be substituted.

## 6. Validation-only controller fit and gold benchmark

Generate raw System-C predictions on the **validation** split first. An empty
adversarial file is intentional here; no gold labels enter calibration.

```bash
: > data/empty_adversarial.jsonl
.venv/bin/python scripts/evaluate_gold.py --systems C \
  --gold data/processed_ait_v2/valid.jsonl \
  --adversarial data/empty_adversarial.jsonl \
  --predictions-dir data/calibration_qwen3 \
  --out data/calibration_run_qwen3.json --bootstrap 200
.venv/bin/python scripts/fit_calibration.py \
  --valid data/processed_ait_v2/valid.jsonl \
  --predictions data/calibration_qwen3/gold/C.jsonl \
  --out configs/controller_calibrated.json
```

Then execute all four systems (A rules; B untuned/minimal; C tuned+controller; D
untuned+same scaffold). `evaluate_gold.py` defaults to the fitted config when it
exists. Its report records every resolved argument and exact command.

```bash
make benchmark-gold
make adversarial-guard
make token-audit
.venv/bin/python scripts/score_german_summaries.py --per-system 50 --seed 20261122
```

Bootstrap default: 1000 iterations, seed 20261122. Compare gold/adversarial hashes,
adapter hash, all per-metric `n`, CI, per-attack rows, and acceptance gates. Never
replace the full A–D report with the rule-only smoke artifact. German scores are
model-graded provisional until qualified human raters replace them.

## 7. Demo and deployment

```bash
make demo                 # offline after model/adapter cache exists, five cases + naive control
LOKALSOC_API_KEY=dev-only-change-me \
LOKALSOC_PSEUDO_SECRET=dev-only-pseudo-secret \
.venv/bin/uvicorn lokalsoc.api:app --host 127.0.0.1 --port 8080
```

`docker compose up --build` is the CUDA/base-model deployment profile, **not a
PEFT fine-tuned deployment**, and requires NVIDIA plus model download on first run.
Production additionally requires all three OIDC settings, real read-only SIEM
credentials, a private CA, and secrets. Shared API keys are rejected in production.
A clean-machine runtime gate is distinct from `docker compose config --quiet`;
do not mark it passed unless `/api/v1/health`, dashboard, model `/v1/models`, and
five real investigations succeed.

## 8. Reproduce v3 Multi-Sensor Corpus, Q8_0 GGUF / Ollama Export & Hard Adversarial Suite

```bash
# 1. Build leak-free v3 multi-sensor corpus (AIT-ADS + SOC-MLD + parent-disjoint Splunk Sysmon)
.venv/bin/python scripts/build_dataset_v3.py
make token-audit

# 2. Train 360-iteration v3 QLoRA adapter (seed=42, Rank 32)
.venv/bin/python scripts/train_qlora_mlx.py --config configs/qlora_mlx_v3_multisensor_qwen3.yaml

# 3. Fit validation-only v3 controller calibration (n=143)
: > data/empty_adversarial.jsonl
.venv/bin/python scripts/evaluate_gold.py --gold data/processed_v3/valid.jsonl \
  --adversarial data/empty_adversarial.jsonl --systems C \
  --adapter checkpoints/lokalsoc-qwen3-4b-v3-multisensor \
  --predictions-dir data/calibration_qwen3_v3 --out data/calibration_run_qwen3_v3.json
.venv/bin/python scripts/fit_calibration.py \
  --valid data/processed_v3/valid.jsonl \
  --predictions data/calibration_qwen3_v3/gold/C.jsonl \
  --out configs/controller_calibrated_v3.json

# 4. Fuse BF16, convert to direct Q8_0 GGUF, import into Ollama & verify 5/5 on all 3 runtimes
make export-ollama

# 5. Run full v3 Gold (n=219) + Adversarial v2 (n=30) + Hard Adversarial v3 (n=50) + Demo + HF staging
make benchmark-gold-v3
.venv/bin/python scripts/evaluate_gold.py --gold data/gold_v1/gold.jsonl --limit 0 \
  --adversarial data/adversarial_v3_hard.jsonl --systems A,B,C,D \
  --adapter checkpoints/lokalsoc-qwen3-4b-v3-multisensor \
  --predictions-dir data/adv_v3_hard_predictions --out data/adversarial_v3_hard_benchmark.json
make demo
make prepare-hf
```

Expected v3 artifact hashes:
- `data/mlx_sft_v3_balanced/train.jsonl`: `a14627ebcaa4bf2bc65c5bd0bb5743e2c903128f3bcaf9d978e98f5c59e5bba9` (`873` rows, `0` over 3,840 tokens)
- `checkpoints/lokalsoc-qwen3-4b-v3-multisensor/adapters.safetensors`: `18e9068391b47ad68d95e97ce612a90d308fe89efab3715c26f180781b1bcb00` (`112.02 MB`, `0` NaN/Inf)
- `checkpoints/lokalsoc-qwen3-4b-v3-multisensor-gguf/lokalsoc-de-4b-v3-q8_0.gguf`: `228ef4dd342cf24b4b83f32937d9950981728ed594cbe1ed21225fc50ebf66ed` (`4.28 GB`)

