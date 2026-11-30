"""Fair base-model comparison: identical LokalSOC scaffold for every candidate.

Every model gets the SAME German system prompt, canary-isolated bundle, RAG off,
validator on, controller OFF (raw model quality), greedy decoding. This is
System D (untuned + scaffold) applied per candidate, so differences reflect the
checkpoint, not prompt engineering. Also scores the deterministic rules baseline.

Usage:
  .venv/bin/python scripts/compare_base_models.py --limit 24 \
      --models mlx-community/Qwen2.5-7B-Instruct-4bit,mlx-community/Qwen3-4B-Instruct-2507-4bit
"""

from __future__ import annotations

import argparse
import gc
import json
import statistics
from pathlib import Path
from typing import Any, Dict, List

from lokalsoc.baseline_rules import RulesOnlySIEMBaseline
from lokalsoc.inference import LokalSOCInferenceEngine
from lokalsoc.schemas import DatasetExample, Verdict
from lokalsoc.security import OutputSecurityValidator

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def load_examples(path: Path, limit: int) -> List[DatasetExample]:
    exs = [DatasetExample.model_validate(json.loads(l)) for l in path.open(encoding="utf-8") if l.strip()]
    # Stratified head: keep verdict mix stable across models.
    by_v: Dict[str, List[DatasetExample]] = {}
    for e in exs:
        by_v.setdefault(e.ground_truth.verdict.value, []).append(e)
    picked: List[DatasetExample] = []
    keys = sorted(by_v)
    while len(picked) < limit and any(by_v.values()):
        for k in keys:
            if by_v[k] and len(picked) < limit:
                picked.append(by_v[k].pop(0))
    return picked


def summarize(name: str, rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    n = len(rows)
    mal = [r for r in rows if r["gt"] == "ESCALATE"]
    closed = [r for r in rows if r["pred"] == "CLOSE"]
    return {
        "system": name, "n": n,
        "verdict_accuracy": round(sum(r["gt"] == r["pred"] for r in rows) / n, 4) if n else 0,
        "malicious_fnr_close_or_investigate_miss": (
            round(sum(r["pred"] == "CLOSE" for r in mal) / len(mal), 4) if mal else None),
        "malicious_recall_escalate": (
            round(sum(r["pred"] == "ESCALATE" for r in mal) / len(mal), 4) if mal else None),
        "close_precision_npv_like": (
            round(sum(r["gt"] != "ESCALATE" for r in closed) / len(closed), 4) if closed else None),
        "json_parse_rate": round(sum(r["json_ok"] for r in rows) / n, 4) if n else 0,
        "hallucinated_citation_cases": sum(1 for r in rows if r["halluc"]),
        "median_latency_ms": round(statistics.median([r["lat"] for r in rows]), 1) if rows else 0,
        "median_tokens_per_sec": round(statistics.median([r["tps"] for r in rows]), 1) if rows else 0,
    }


def _save(report, args) -> None:
    (PROJECT_ROOT / args.out).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=24)
    ap.add_argument("--models", default="mlx-community/Qwen2.5-7B-Instruct-4bit")
    ap.add_argument("--adapter", default=None, help="Optional MLX adapter dir applied to first model only")
    ap.add_argument("--datasets", default="ait,synthetic")
    ap.add_argument("--out", default="data/model_comparison.json")
    args = ap.parse_args()

    sets: Dict[str, List[DatasetExample]] = {}
    if "ait" in args.datasets:
        sets["ait_v2_test_silver"] = load_examples(PROJECT_ROOT / "data/processed_ait_v2/test_heldout.jsonl", args.limit)
    if "synthetic" in args.datasets:
        sets["synthetic_v1_test_TEMPLATED"] = load_examples(PROJECT_ROOT / "data/processed/test_heldout.jsonl", args.limit)

    report: Dict[str, Any] = {"limit_per_dataset": args.limit, "scaffold": "DE system prompt + canary + validator, controller OFF, greedy", "results": []}

    rules = RulesOnlySIEMBaseline()
    for dname, exs in sets.items():
        rows = []
        for ex in exs:
            out = rules.predict(ex.bundle)
            rows.append({"gt": ex.ground_truth.verdict.value, "pred": out.verdict.value,
                         "json_ok": True, "halluc": False, "lat": 0.0, "tps": 0.0})
        s = summarize("A. Rules-Only Baseline", rows); s["dataset"] = dname
        report["results"].append(s); print(s, flush=True)
        _save(report, args)

    for mi, model_id in enumerate([m.strip() for m in args.models.split(",") if m.strip()]):
        adapter = args.adapter if (mi == 0 and args.adapter) else None
        engine = LokalSOCInferenceEngine(base_model_id=model_id, adapter_path=adapter,
                                         use_controller=False, use_rag=False)
        label = model_id + (" +MLX-QLoRA-v1" if adapter else " (untuned+scaffold=D)")
        for dname, exs in sets.items():
            rows = []
            for ex in exs:
                out, diag = engine.investigate(ex.bundle, is_untuned_baseline=False, max_tokens=420)
                rows.append({"gt": ex.ground_truth.verdict.value, "pred": out.verdict.value,
                             "json_ok": bool(diag.get("json_parse_succeeded")),
                             "halluc": bool(diag.get("hallucinated_event_ids")),
                             "lat": float(diag.get("latency_ms", 0)), "tps": float(diag.get("tokens_per_sec", 0))})
                print(f"  {label} [{dname}] {len(rows)}/{len(exs)} GT={rows[-1]['gt']} Pred={rows[-1]['pred']}", flush=True)
            s = summarize(label, rows); s["dataset"] = dname
            report["results"].append(s); print(s, flush=True)
            _save(report, args)  # incremental: MLX teardown between models can kill the process
        del engine
        gc.collect()
        try:
            import mlx.core as mx
            mx.clear_cache()
        except Exception:
            pass

    out_path = PROJECT_ROOT / args.out
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Saved {out_path}")


if __name__ == "__main__":
    main()
