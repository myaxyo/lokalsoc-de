"""Load an MLX adapter or fused model in this fresh process and verify five outputs."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Any

os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")

from lokalsoc.inference import LokalSOCInferenceEngine
from lokalsoc.schemas import DatasetExample, Verdict

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", required=True)
    parser.add_argument("--adapter", type=Path, default=None)
    parser.add_argument("--gold", type=Path, default=ROOT / "data/gold_v1/gold.jsonl")
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--max-tokens", type=int, default=420)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    rows = [json.loads(line) for line in args.gold.read_text(encoding="utf-8").splitlines() if line]
    examples = [DatasetExample.model_validate(row) for row in rows]
    selected = []
    for verdict in (Verdict.ESCALATE, Verdict.CLOSE, Verdict.INVESTIGATE):
        selected.append(next(ex for ex in examples if ex.ground_truth.verdict == verdict))
    for ex in examples:
        if len(selected) >= args.samples:
            break
        if ex not in selected:
            selected.append(ex)
    selected = selected[:args.samples]

    engine = LokalSOCInferenceEngine(base_model_id=args.model, adapter_path=args.adapter, use_controller=True, use_rag=False)
    results = []
    for ex in selected:
        out, diag = engine.investigate(ex.bundle, max_tokens=args.max_tokens)
        results.append({
            "example_id": ex.example_id,
            "schema_valid": bool(diag.get("json_parse_succeeded") and diag.get("raw_schema_valid")),
            "verdict": out.verdict.value,
            "output": out.model_dump(mode="json"),
            "diagnostics": diag,
        })
        print(f"{ex.example_id}: schema={results[-1]['schema_valid']} verdict={out.verdict.value}", flush=True)
    digest = hashlib.sha256(args.adapter.joinpath("adapters.safetensors").read_bytes()).hexdigest() if args.adapter else None
    report = {
        "fresh_process_load": True,
        "model": args.model,
        "adapter": str(args.adapter) if args.adapter else None,
        "adapter_sha256": digest,
        "n": len(results),
        "all_schema_valid": all(row["schema_valid"] for row in results),
        "results": results,
        "label_provenance": "gold deterministic two-pass review; load gate only, not accuracy benchmark",
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if not report["all_schema_valid"]:
        raise RuntimeError("Artifact loaded but one or more outputs were not schema-valid JSON")
    print(json.dumps({"model": args.model, "adapter": str(args.adapter), "n": len(results), "all_schema_valid": True}))


if __name__ == "__main__":
    main()
