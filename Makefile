.PHONY: test token-audit adversarial-guard demo benchmark-gold benchmark-gold-v3 export-ollama prepare-hf

PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest

test:
	$(PYTEST) -q

token-audit:
	$(PYTHON) scripts/audit_sft_tokens.py --model mlx-community/Qwen3-4B-Instruct-2507-4bit --max-seq 3840 \
		data/mlx_sft_v3_balanced/train.jsonl data/mlx_sft_v3_balanced/valid.jsonl data/mlx_sft_v3_balanced/test.jsonl

adversarial-guard:
	$(PYTHON) -m pytest -q tests/test_prompt_injection_and_security.py tests/test_hardening_v2.py tests/test_siem_opensearch.py tests/test_security_v3.py tests/test_v3_leakage_and_exports.py

demo:
	$(PYTHON) scripts/demo.py --naive

benchmark-gold:
	$(PYTHON) scripts/evaluate_gold.py --systems A,B,C,D \
		--adapter checkpoints/lokalsoc-qwen3-4b-v2-ait \
		--predictions-dir data/gold_predictions_qwen3 \
		--out data/gold_benchmark_qwen3.json

benchmark-gold-v3:
	$(PYTHON) scripts/evaluate_gold.py --systems A,B,C,D --resume \
		--adapter checkpoints/lokalsoc-qwen3-4b-v3-multisensor \
		--predictions-dir data/gold_predictions_qwen3_v3 \
		--out data/gold_benchmark_qwen3_v3.json

export-ollama:
	$(PYTHON) scripts/export_gguf_and_ollama.py \
		--adapter checkpoints/lokalsoc-qwen3-4b-v3-multisensor \
		--fused checkpoints/lokalsoc-qwen3-4b-v3-multisensor-fused \
		--gguf-out checkpoints/lokalsoc-qwen3-4b-v3-multisensor-gguf/lokalsoc-de-4b-v3-q8_0.gguf \
		--ollama-tag lokalsoc-de:4b-v3

prepare-hf:
	$(PYTHON) scripts/prepare_hf_release.py
