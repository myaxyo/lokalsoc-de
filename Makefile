.PHONY: test token-audit adversarial-guard demo benchmark-gold

PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest

test:
	$(PYTEST) -q

token-audit:
	$(PYTHON) scripts/audit_sft_tokens.py --model mlx-community/Qwen3-4B-Instruct-2507-4bit --max-seq 3840 \
		data/mlx_sft_v2_balanced/train.jsonl data/mlx_sft_v2_balanced/valid.jsonl data/mlx_sft_v2_balanced/test.jsonl

adversarial-guard:
	$(PYTHON) -m pytest -q tests/test_prompt_injection_and_security.py tests/test_hardening_v2.py tests/test_siem_opensearch.py

demo:
	$(PYTHON) scripts/demo.py --naive

benchmark-gold:
	$(PYTHON) scripts/evaluate_gold.py --systems A,B,C,D \
		--adapter checkpoints/lokalsoc-qwen3-4b-v2-ait \
		--predictions-dir data/gold_predictions_qwen3 \
		--out data/gold_benchmark_qwen3.json
